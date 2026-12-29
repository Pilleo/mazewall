package io.mazewall.portal.internal
import io.mazewall.portal.PortalDevReattach
import io.mazewall.portal.PortalWorkerLogEntry
import io.mazewall.portal.PortalWorkerLogSink
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.logging.Level
import java.util.logging.Logger

/** Drains one owned child stream with bounded lines and retention; never writes child data to disk. */
internal class PortalWorkerOutput(
    input: InputStream,
    private val logSink: PortalWorkerLogSink? = null,
    private val group: String = "",
    private val workerPid: Long = -1L,
    private val generation: String = "",
    private val logRateLimiter: WorkerLogRateLimiter = WorkerLogRateLimiter(),
    sinkFailureLogger: Logger = LOGGER,
    sinkFailureClockNanos: () -> Long = System::nanoTime,
    sinkFailureThrottleNanos: Long = DEFAULT_SINK_FAILURE_THROTTLE_NANOS,
) {
    val ready = CountDownLatch(1)

    @Volatile var readinessObserved = false
        private set
    private val lines = ArrayDeque<String>()
    private var droppedLines = 0L
    private var truncatedLines = 0L
    private var failure: IOException? = null
    private val sinkFailures = SinkFailureTracker(sinkFailureClockNanos, sinkFailureLogger, sinkFailureThrottleNanos)
    val thread: Thread = Thread.ofPlatform().daemon().name("portal-worker-output").start {
        try {
            input.bufferedReader().use { reader ->
                val line = StringBuilder(MAX_LINE)
                var truncated = false
                while (true) {
                    val next = reader.read()
                    if (next == -1) {
                        if (line.isNotEmpty() || truncated) record(line.toString(), truncated, complete = false)
                        break
                    }
                    if (next == '\n'.code) {
                        record(line.toString().removeSuffix("\r"), truncated, complete = true)
                        line.setLength(0)
                        truncated = false
                    } else if (line.length < MAX_LINE) {
                        val character = next.toChar()
                        line.append(if (character.isISOControl() && character != '\r' && character != '\u001B') '?' else character)
                    } else {
                        truncated = true
                    }
                }
            }
        } catch (error: IOException) {
            synchronized(this) { failure = error }
        } finally {
            ready.countDown()
        }
    }

    @Synchronized
    fun snapshot(): PortalWorkerDiagnostics = PortalWorkerDiagnostics(lines.toList(), droppedLines, truncatedLines, failure)

    fun droppedLogLines(): Long = logRateLimiter.droppedCount()

    fun sinkFailureCount(): Long = sinkFailures.totalFailures()

    private fun record(
        line: String,
        truncated: Boolean,
        complete: Boolean,
    ) {
        val sanitized = PortalWorkerLogProtocol.stripAnsiAndControl(line)
        val isReady = complete && !truncated && sanitized == READY
        synchronized(this) {
            if (isReady) {
                readinessObserved = true
                ready.countDown()
            }
            if (lines.size == MAX_LINES) {
                lines.removeFirst()
                droppedLines++
            }
            lines.addLast(sanitized)
            if (truncated) truncatedLines++
        }
        val sink = logSink ?: return
        if (isReady || sanitized.startsWith(PortalDevReattach.MARKER_PREFIX)) return
        val byteCost = sanitized.encodeToByteArray().size
        when (val decision = logRateLimiter.tryAcquire(byteCost)) {
            LogRateLimitDecision.Drop -> Unit
            is LogRateLimitDecision.Emit -> {
                val entry = PortalWorkerLogProtocol.toEntry(sanitized, group, workerPid, generation, decision.droppedSinceLast)
                emitToSink(sink, entry)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [host-boundary] Isolate throwing PortalWorkerLogSink callbacks so a failing log sink never kills the stdout/stderr drainer thread; fatal Errors propagate.
    @Suppress("TooGenericExceptionCaught")
    private fun emitToSink(
        sink: PortalWorkerLogSink,
        entry: PortalWorkerLogEntry,
    ) {
        try {
            sink.accept(entry)
        } catch (failure: Exception) {
            sinkFailures.recordFailure(group, workerPid, failure)
        }
    }

    private companion object {
        const val MAX_LINES = 64
        const val MAX_LINE = 1024
        const val READY = "MAZEWALL_PORTAL_WORKER_READY"
        val DEFAULT_SINK_FAILURE_THROTTLE_NANOS: Long = TimeUnit.SECONDS.toNanos(10L)
        val LOGGER: Logger = Logger.getLogger(PortalWorkerOutput::class.java.name)
    }
}

private class SinkFailureTracker(
    private val clockNanos: () -> Long,
    private val logger: Logger,
    private val throttleIntervalNanos: Long,
) {
    private val failures = AtomicLong(0L)
    private var lastLoggedNanos: Long = 0L
    private var loggedOnce: Boolean = false
    private var suppressedSinceLastLog: Long = 0L

    fun totalFailures(): Long = failures.get()

    fun recordFailure(
        group: String,
        workerPid: Long,
        failure: Exception,
    ) {
        val total = failures.incrementAndGet()
        val now = clockNanos()
        val shouldLog = !loggedOnce || (now - lastLoggedNanos) >= throttleIntervalNanos
        if (shouldLog) {
            val suppressed = suppressedSinceLastLog
            suppressedSinceLastLog = 0L
            loggedOnce = true
            lastLoggedNanos = now
            val suffix = if (suppressed > 0L) " ($suppressed additional sink failures suppressed)" else ""
            logger.log(
                Level.WARNING,
                "portal worker log sink failed (group=$group, pid=$workerPid, totalFailures=$total)$suffix",
                failure,
            )
        } else {
            suppressedSinceLastLog++
        }
    }
}

internal data class PortalWorkerDiagnostics(
    val lines: List<String>,
    val droppedLines: Long,
    val truncatedLines: Long,
    val failure: IOException?,
)
