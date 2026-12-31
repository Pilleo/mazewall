package dev.mazewall.portal.internal
import dev.mazewall.portal.PortalWorkerLogEntry
import dev.mazewall.portal.PortalWorkerLogSink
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
    private var retainedLines: RetainedLines = RetainedLines.Normal()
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
    fun snapshot(): PortalWorkerDiagnostics = PortalWorkerDiagnostics(retainedLines.snapshot(), retainedLines.droppedLines, truncatedLines, failure)

    fun droppedLogLines(): Long = logRateLimiter.droppedCount()

    fun sinkFailureCount(): Long = sinkFailures.totalFailures()

    private fun record(
        line: String,
        truncated: Boolean,
        complete: Boolean,
    ) {
        val sanitized = PortalWorkerLogProtocol.stripAnsiAndControl(line)
        val isReady = complete && !truncated && sanitized == READY
        val isProtocolMarker = isReady || (complete && !truncated && sanitized == PARENT_AUTH_PENDING)
        synchronized(this) {
            if (isReady) {
                readinessObserved = true
                ready.countDown()
            }
            retainedLines = appendRetainedLine(retainedLines, sanitized)
            if (truncated) truncatedLines++
        }
        val sink = logSink ?: return
        if (isProtocolMarker) return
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
        const val MAX_LINE = 1024
        const val READY = "MAZEWALL_PORTAL_WORKER_READY"
        const val PARENT_AUTH_PENDING = "MAZEWALL_PORTAL_PARENT_AUTH_PENDING"
        val DEFAULT_SINK_FAILURE_THROTTLE_NANOS: Long = TimeUnit.SECONDS.toNanos(10L)
        val LOGGER: Logger = Logger.getLogger(PortalWorkerOutput::class.java.name)
    }
}

/**
 * Immutable sealed state machine for bounded 64-line head+tail retention: pins the first 16 lines
 * during normal output and switches to pinning up to 32 lines from the first HotSpot
 * `# A fatal error` banner so `# SIGSEGV` and `# Problematic frame` survive long `hs_err` dumps.
 */
private sealed interface RetainedLines {
    val droppedLines: Long

    fun snapshot(): List<String>

    data class Normal(
        val head: List<String> = emptyList(),
        val tail: List<String> = emptyList(),
        override val droppedLines: Long = 0L,
    ) : RetainedLines {
        override fun snapshot(): List<String> = head + tail
    }

    data class FatalBanner(
        val preBanner: List<String>,
        val fatalHead: List<String>,
        val tail: List<String>,
        override val droppedLines: Long,
    ) : RetainedLines {
        override fun snapshot(): List<String> = preBanner + fatalHead + tail
    }
}

private const val RETAINED_MAX_LINES = 64
private const val RETAINED_HEAD_LINES = 16
private const val RETAINED_FATAL_HEAD_LINES = 32
private const val RETAINED_FATAL_ERROR_MARKER = "# A fatal error"

private fun appendRetainedLine(
    state: RetainedLines,
    line: String,
): RetainedLines =
    when (state) {
        is RetainedLines.Normal -> appendNormalLine(state, line)
        is RetainedLines.FatalBanner -> appendFatalBannerLine(state, line)
    }

private fun appendNormalLine(
    state: RetainedLines.Normal,
    line: String,
): RetainedLines {
    if (line.startsWith(RETAINED_FATAL_ERROR_MARKER)) {
        val preBanner = state.head + state.tail
        val overflow = (preBanner.size + 1 - RETAINED_MAX_LINES).coerceAtLeast(0)
        return RetainedLines.FatalBanner(
            preBanner = preBanner.drop(overflow),
            fatalHead = listOf(line),
            tail = emptyList(),
            droppedLines = state.droppedLines + overflow,
        )
    }
    if (state.head.size < RETAINED_HEAD_LINES) {
        return state.copy(head = state.head + line)
    }
    val tailCap = RETAINED_MAX_LINES - state.head.size
    val nextTail = state.tail + line
    val overflow = (nextTail.size - tailCap).coerceAtLeast(0)
    return state.copy(tail = nextTail.drop(overflow), droppedLines = state.droppedLines + overflow)
}

private fun appendFatalBannerLine(
    state: RetainedLines.FatalBanner,
    line: String,
): RetainedLines.FatalBanner {
    if (state.fatalHead.size < RETAINED_FATAL_HEAD_LINES) {
        val nextFatalHead = state.fatalHead + line
        val overflow = (state.preBanner.size + nextFatalHead.size - RETAINED_MAX_LINES).coerceAtLeast(0)
        return state.copy(
            preBanner = state.preBanner.drop(overflow),
            fatalHead = nextFatalHead,
            droppedLines = state.droppedLines + overflow,
        )
    }
    val nextTail = state.tail + line
    val overflow = (state.preBanner.size + state.fatalHead.size + nextTail.size - RETAINED_MAX_LINES).coerceAtLeast(0)
    if (overflow == 0) {
        return state.copy(tail = nextTail)
    }
    val preDrop = minOf(overflow, state.preBanner.size)
    val tailDrop = overflow - preDrop
    return state.copy(
        preBanner = state.preBanner.drop(preDrop),
        tail = nextTail.drop(tailDrop),
        droppedLines = state.droppedLines + overflow,
    )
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
