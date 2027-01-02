package dev.mazewall.kernelhound.internal.scoped

import dev.mazewall.platform.fd.ResourceRetirement
import jdk.jfr.Category
import jdk.jfr.Enabled
import jdk.jfr.Event
import jdk.jfr.Label
import jdk.jfr.Name
import jdk.jfr.Recording
import jdk.jfr.StackTrace
import jdk.jfr.consumer.RecordedEvent
import jdk.jfr.consumer.RecordingFile
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger

/** Factory isolated in its own file so `jdk.jfr` classes are verified only when `jdk.jfr` is present. */
internal fun createJfrBackend(tmpDirSupplier: () -> Path = { Path.of(System.getProperty("java.io.tmpdir", "/tmp")) }): JfrBackend = JfrBackendImpl(tmpDirSupplier)

internal fun <T : AutoCloseable> configureAndStartRecording(
    recording: T,
    configure: (T) -> Unit,
): T = ResourceRetirement.applyOrClose(recording, configure)

@Name("dev.mazewall.ScopeFence")
@Label("Mazewall Scope Fence")
@Category("Mazewall")
@StackTrace(false)
@Enabled(true)
private class ScopeFenceEvent : Event() {
    @JvmField
    var scopeSeq: Long = 0L

    @JvmField
    var phase: Int = 0
}

internal sealed interface RawJfrEvent {
    data class Fence(
        val startTime: Instant,
        val endTime: Instant,
        val scopeSeq: Long,
        val phase: Int,
    ) : RawJfrEvent

    data class DataLoss(
        val startTime: Instant,
        val endTime: Instant,
    ) : RawJfrEvent

    data class SocketWrite(
        val socketWrite: JfrSocketWriteEvent,
    ) : RawJfrEvent
}

/**
 * Pure causal filter over decoded JFR events for unit testing without spawning a real `Recording`.
 *
 * Uses [ScopeFenceEvent] (`PHASE_BEGIN` / `PHASE_END`) timestamps in JFR's own monotonic clock domain,
 * eliminating `CLOCK_REALTIME` vs TSC skew and cross-scope bleed.
 */
internal object JfrFenceFilter {
    const val PHASE_BEGIN: Int = 1
    const val PHASE_END: Int = 2
    const val FENCE_EVENT_NAME: String = "dev.mazewall.ScopeFence"
    const val DATA_LOSS_EVENT_NAME: String = "jdk.DataLoss"
    const val SOCKET_WRITE_EVENT_NAME: String = "jdk.SocketWrite"

    internal fun filter(
        events: List<RawJfrEvent>,
        scopeSeq: Long,
    ): JfrWindowDump {
        val beginTs = events.firstFenceBegin(scopeSeq)
        val endTs = events.lastFenceEnd(scopeSeq)
        val dataLossSeen = events.any { it is RawJfrEvent.DataLoss }
        if (beginTs == null || endTs == null || dataLossSeen) {
            return JfrWindowDump(emptyList(), ringWrapped = true)
        }
        val matched = events
            .asSequence()
            .filterIsInstance<RawJfrEvent.SocketWrite>()
            .map { it.socketWrite }
            .filter { !it.endTime.isBefore(beginTs) && !it.startTime.isAfter(endTs) }
            .toList()
        return JfrWindowDump(matched, ringWrapped = false)
    }

    private fun List<RawJfrEvent>.firstFenceBegin(scopeSeq: Long): Instant? =
        asSequence()
            .filterIsInstance<RawJfrEvent.Fence>()
            .filter { it.scopeSeq == scopeSeq && it.phase == PHASE_BEGIN }
            .map { it.startTime }
            .minOrNull()

    private fun List<RawJfrEvent>.lastFenceEnd(scopeSeq: Long): Instant? =
        asSequence()
            .filterIsInstance<RawJfrEvent.Fence>()
            .filter { it.scopeSeq == scopeSeq && it.phase == PHASE_END }
            .map { it.endTime }
            .maxOrNull()
}

internal class JfrRecordingLifecycle<T : AutoCloseable>(
    initial: T,
    private val startNew: () -> T,
    private val stopAction: (T) -> Unit,
    private val closeAction: (T) -> Unit = { it.close() },
    private val rotationEventThreshold: Int = ROTATION_EVENT_THRESHOLD,
    private val rotationDumpThreshold: Int = ROTATION_DUMP_THRESHOLD,
) {
    private val lock = Any()
    private val activeScopes = AtomicInteger(0)
    private val inFlightDumps = AtomicInteger(0)
    private val dumpsSinceRotation = AtomicInteger(0)
    private var retired: Boolean = false
    private var lastEventCount: Int = 0
    private var recording: T = initial

    fun enterScope(onEntered: () -> Unit) {
        synchronized(lock) {
            if (retired) return
            activeScopes.incrementAndGet()
            onEntered()
        }
    }

    fun markScopeEnd(onMark: () -> Unit) {
        synchronized(lock) {
            if (retired) return
            onMark()
        }
    }

    fun beginDump(): T? =
        synchronized(lock) {
            if (retired) return null
            inFlightDumps.incrementAndGet()
            recording
        }

    fun recordDumpMetrics(eventCount: Int) {
        synchronized(lock) {
            lastEventCount = eventCount
            dumpsSinceRotation.incrementAndGet()
        }
    }

    fun endDump() {
        var toCloseRetired: T? = null
        val oldAfterDump: T? =
            synchronized(lock) {
                val remainingDumps = inFlightDumps.decrementAndGet()
                when {
                    retired && remainingDumps == 0 -> {
                        toCloseRetired = recording
                        null
                    }
                    remainingDumps == 0 && activeScopes.get() == 0 && !retired -> rotateLocked()
                    else -> null
                }
            }
        oldAfterDump?.let(::stopAndClose)
        toCloseRetired?.let(closeAction)
    }

    fun releaseScope() {
        val old: T? =
            synchronized(lock) {
                if (retired) return
                val current = activeScopes.get()
                check(current > 0) { "JfrBackendImpl.releaseScope() called with no active scope (double release)" }
                val remaining = activeScopes.decrementAndGet()
                if (remaining == 0 && inFlightDumps.get() == 0) {
                    rotateLocked()
                } else {
                    null
                }
            }
        old?.let(::stopAndClose)
    }

    fun retire() {
        val toClose: T? =
            synchronized(lock) {
                if (retired) return
                retired = true
                if (inFlightDumps.get() == 0) recording else null
            }
        toClose?.let(closeAction)
    }

    internal fun currentRecording(): T = synchronized(lock) { recording }

    private fun stopAndClose(rec: T) {
        try {
            stopAction(rec)
        } finally {
            closeAction(rec)
        }
    }

    private fun rotateLocked(): T? {
        val shouldRotate =
            activeScopes.get() == 0 &&
                (lastEventCount >= rotationEventThreshold || dumpsSinceRotation.get() >= rotationDumpThreshold)
        if (!shouldRotate) return null
        val previous = recording
        return try {
            recording = startNew()
            lastEventCount = 0
            dumpsSinceRotation.set(0)
            previous
        } catch (_: IllegalStateException) {
            null
        } catch (_: UnsupportedOperationException) {
            null
        }
    }

    internal companion object {
        const val ROTATION_EVENT_THRESHOLD: Int = 8_192
        const val ROTATION_DUMP_THRESHOLD: Int = 64
    }
}

private class JfrBackendImpl(
    private val tmpDirSupplier: () -> Path,
) : JfrBackend {
    // SUPPRESSION-RATIONALE: [ownership-transfer] Initial Recording is owned and closed by JfrRecordingLifecycle on rotation or retire.
    @Suppress("MissingUseCall")
    private val lifecycle =
        JfrRecordingLifecycle(
            initial = startNewRecording(),
            startNew = ::startNewRecording,
            stopAction = { it.stop() },
        )

    override fun enterScope(scopeSeq: Long) {
        lifecycle.enterScope { emitFence(scopeSeq, JfrFenceFilter.PHASE_BEGIN) }
    }

    override fun markScopeEnd(scopeSeq: Long) {
        lifecycle.markScopeEnd { emitFence(scopeSeq, JfrFenceFilter.PHASE_END) }
    }

    override fun dumpScope(scopeSeq: Long): JfrWindowDump? {
        val current = lifecycle.beginDump() ?: return null
        val tmpDir = tmpDirSupplier()
        var tmp: Path? = null
        return try {
            val file = createPrivateTempJfrFile(tmpDir)
            tmp = file
            current.dump(file)
            val rawEvents = readRawEvents(file)
            lifecycle.recordDumpMetrics(rawEvents.size)
            JfrFenceFilter.filter(rawEvents, scopeSeq)
        } catch (_: IOException) {
            // Read-only or full /tmp: caller fails closed when JFR is required for soundness.
            null
        } finally {
            tmp?.let { file ->
                try {
                    Files.deleteIfExists(file)
                } catch (_: IOException) {
                    // Best-effort temp file cleanup.
                }
            }
            lifecycle.endDump()
        }
    }

    override fun releaseScope() {
        lifecycle.releaseScope()
    }

    private fun createPrivateTempJfrFile(tmpDir: Path): Path =
        try {
            val attrs = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
            Files.createTempFile(tmpDir, JfrSocketWriteRecorder.tempFilePrefix, ".jfr", attrs)
        } catch (_: UnsupportedOperationException) {
            Files.createTempFile(tmpDir, JfrSocketWriteRecorder.tempFilePrefix, ".jfr")
        }

    private fun emitFence(
        scopeSeq: Long,
        phase: Int,
    ) {
        val event = ScopeFenceEvent()
        event.scopeSeq = scopeSeq
        event.phase = phase
        event.commit()
    }

    private fun startNewRecording(): Recording =
        // SUPPRESSION-RATIONALE: [ownership-transfer] Recording is closed via applyOrClose on setup failure or owned by JfrBackendImpl.recording.
        @Suppress("MissingUseCall")
        configureAndStartRecording(Recording()) { recording ->
            recording.name = "mazewall-scoped-sbob-socket-write"
            recording.isToDisk = false
            recording.enable(ScopeFenceEvent::class.java)
            recording.enable(JfrFenceFilter.DATA_LOSS_EVENT_NAME)
            // OpenJDK 25 provides only jdk.SocketWrite (TCP and AF_UNIX SocketChannel); no
            // jdk.DatagramChannelWrite or UDP write event exists, and Recording.enable silently ignores unknown names.
            recording
                .enable(JfrFenceFilter.SOCKET_WRITE_EVENT_NAME)
                .withThreshold(Duration.ZERO)
                .withStackTrace()
            recording.start()
        }

    override fun retire() {
        lifecycle.retire()
    }

    private fun readRawEvents(file: Path): List<RawJfrEvent> {
        val out = mutableListOf<RawJfrEvent>()
        RecordingFile(file).use { reader ->
            while (reader.hasMoreEvents()) {
                val event = reader.readEvent()
                toRawEvent(event)?.let { out += it }
            }
        }
        return out
    }

    private fun toRawEvent(event: RecordedEvent): RawJfrEvent? =
        when (event.eventType.name) {
            JfrFenceFilter.FENCE_EVENT_NAME -> RawJfrEvent.Fence(
                startTime = event.startTime,
                endTime = event.endTime,
                scopeSeq = event.getLong("scopeSeq"),
                phase = event.getInt("phase"),
            )
            JfrFenceFilter.DATA_LOSS_EVENT_NAME -> RawJfrEvent.DataLoss(
                startTime = event.startTime,
                endTime = event.endTime,
            )
            JfrFenceFilter.SOCKET_WRITE_EVENT_NAME -> parseSocketWrite(event)?.let(RawJfrEvent::SocketWrite)
            else -> null
        }

    private fun parseSocketWrite(event: RecordedEvent): JfrSocketWriteEvent? {
        val rawAddr = event.getString("address") ?: return null
        val frames =
            event.stackTrace
                ?.frames
                ?.take(MAX_FRAMES)
                ?.mapNotNull { frame ->
                    frame.method?.let { m ->
                        "${m.type?.name ?: "<unknown>"}.${m.name}:${frame.lineNumber}"
                    }
                }.orEmpty()
        return JfrSocketWriteEvent(
            startTime = event.startTime,
            endTime = event.endTime,
            address = normalizeIpHost(rawAddr),
            port = event.getInt("port"),
            bytesWritten = event.getLong("bytesWritten"),
            threadName = event.thread?.javaName ?: "unknown",
            topFrames = frames,
        )
    }

    private companion object {
        private const val MAX_FRAMES = 48
    }
}
