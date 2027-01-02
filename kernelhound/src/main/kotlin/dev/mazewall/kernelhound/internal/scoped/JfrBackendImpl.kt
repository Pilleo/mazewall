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

private class JfrBackendImpl(
    private val tmpDirSupplier: () -> Path,
) : JfrBackend {
    private val lock = Any()
    private val activeScopes = AtomicInteger(0)
    private val inFlightDumps = AtomicInteger(0)
    private val dumpsSinceRotation = AtomicInteger(0)
    private var retired: Boolean = false
    private var lastEventCount: Int = 0
    private var recording: Recording = startNewRecording()

    override fun enterScope(scopeSeq: Long) {
        synchronized(lock) {
            if (retired) return
            activeScopes.incrementAndGet()
            emitFence(scopeSeq, JfrFenceFilter.PHASE_BEGIN)
        }
    }

    override fun markScopeEnd(scopeSeq: Long) {
        synchronized(lock) {
            if (retired) return
            emitFence(scopeSeq, JfrFenceFilter.PHASE_END)
        }
    }

    override fun dumpScope(scopeSeq: Long): JfrWindowDump? {
        val current =
            synchronized(lock) {
                if (retired) return null
                inFlightDumps.incrementAndGet()
                recording
            }
        val tmpDir = tmpDirSupplier()
        var tmp: Path? = null
        return try {
            val file = createPrivateTempJfrFile(tmpDir)
            tmp = file
            current.dump(file)
            val rawEvents = readRawEvents(file)
            synchronized(lock) {
                lastEventCount = rawEvents.size
                dumpsSinceRotation.incrementAndGet()
            }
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
            val oldAfterDump: Recording? =
                synchronized(lock) {
                    val remainingDumps = inFlightDumps.decrementAndGet()
                    if (remainingDumps == 0 && activeScopes.get() == 0 && !retired) {
                        rotateLocked()
                    } else {
                        null
                    }
                }
            oldAfterDump?.use { it.stop() }
        }
    }

    override fun releaseScope() {
        val old: Recording? =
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
        old?.use { it.stop() }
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

    private fun rotateLocked(): Recording? {
        val shouldRotate =
            activeScopes.get() == 0 &&
                (lastEventCount >= ROTATION_EVENT_THRESHOLD || dumpsSinceRotation.get() >= ROTATION_DUMP_THRESHOLD)
        return if (!shouldRotate) {
            null
        } else {
            val previous = recording
            recording = startNewRecording()
            lastEventCount = 0
            dumpsSinceRotation.set(0)
            previous
        }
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
        val toClose: Recording =
            synchronized(lock) {
                if (retired) return
                retired = true
                recording
            }
        toClose.close()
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
        private const val ROTATION_EVENT_THRESHOLD = 8_192
        private const val ROTATION_DUMP_THRESHOLD = 64
    }
}
