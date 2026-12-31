package dev.mazewall.profiler.internal

import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import java.util.concurrent.atomic.AtomicLong

internal data class ProfilerRetentionLimits(
    val maxRetainedEvents: Int = DEFAULT_MAX_RETAINED_EVENTS,
    val maxRetainedBytes: Long = DEFAULT_MAX_RETAINED_BYTES,
    val maxStackKeys: Int = DEFAULT_MAX_STACK_KEYS,
    val maxStackSamplesPerKey: Int = DEFAULT_MAX_STACK_SAMPLES_PER_KEY,
    val maxTotalStackSamples: Int = DEFAULT_MAX_TOTAL_STACK_SAMPLES,
    val maxDedupEntries: Int = DEFAULT_MAX_DEDUP_ENTRIES,
) {
    init {
        require(maxRetainedEvents > 0) { "maxRetainedEvents must be positive" }
        require(maxRetainedBytes > 0L) { "maxRetainedBytes must be positive" }
        require(maxStackKeys > 0) { "maxStackKeys must be positive" }
        require(maxStackSamplesPerKey > 0) { "maxStackSamplesPerKey must be positive" }
        require(maxTotalStackSamples > 0) { "maxTotalStackSamples must be positive" }
        require(maxDedupEntries > 0) { "maxDedupEntries must be positive" }
    }

    companion object {
        const val DEFAULT_MAX_RETAINED_EVENTS = 16_384
        const val DEFAULT_MAX_RETAINED_BYTES = 8L * 1024L * 1024L
        const val DEFAULT_MAX_STACK_KEYS = 4_096
        const val DEFAULT_MAX_STACK_SAMPLES_PER_KEY = 16
        const val DEFAULT_MAX_TOTAL_STACK_SAMPLES = 16_384
        const val DEFAULT_MAX_DEDUP_ENTRIES = 8_192
        val DEFAULT = ProfilerRetentionLimits()
    }
}

/**
 * Thread-safe bounded retained-evidence buffer for a single [dev.mazewall.profiler.api.ProfilerSession].
 *
 * Uses O(1) ring/deque appends instead of `CopyOnWriteArrayList` whole-array copies and accounts
 * deterministically for any discarded events or stack samples so completeness cannot overclaim.
 */
internal class BoundedSessionEvidence(
    val limits: ProfilerRetentionLimits = ProfilerRetentionLimits.DEFAULT,
    val captureStackTraces: Boolean = true,
) {
    private val lock = Any()
    private val events = ArrayDeque<TraceEvent>()
    private val stacks = LinkedHashMap<TraceEvent, MutableList<Array<StackTraceElement>>>()
    private val droppedEventsCounter = AtomicLong(0L)
    private val droppedStackSamplesCounter = AtomicLong(0L)

    @Volatile
    private var currentRetainedBytes: Long = 0L

    @Volatile
    private var currentTotalStackSamples: Int = 0

    val retainedBytes: Long
        get() = currentRetainedBytes

    val retainedEventCount: Int
        get() = synchronized(lock) { events.size }

    val retainedStackKeyCount: Int
        get() = synchronized(lock) { stacks.size }

    val retainedStackSampleCount: Int
        get() = currentTotalStackSamples

    val droppedEvents: Long
        get() = droppedEventsCounter.get()

    val droppedStackSamples: Long
        get() = droppedStackSamplesCounter.get()

    fun record(
        event: TraceEvent,
        stackFrames: Array<StackTraceElement>? = event.jvmStackTrace,
    ) {
        val eventBytes = estimateEventBytes(event)
        val stackBytes = if (captureStackTraces && stackFrames != null) estimateStackBytes(stackFrames) else 0L
        synchronized(lock) {
            if (events.size >= limits.maxRetainedEvents || currentRetainedBytes + eventBytes > limits.maxRetainedBytes) {
                droppedEventsCounter.incrementAndGet()
                return
            }
            events.addLast(event)
            currentRetainedBytes += eventBytes
            if (captureStackTraces && stackFrames != null) {
                recordStackLocked(event, stackFrames, stackBytes)
            }
        }
    }

    private fun recordStackLocked(
        event: TraceEvent,
        stackFrames: Array<StackTraceElement>,
        stackBytes: Long,
    ) {
        val existingSamples = stacks[event]
        val exceedsKeys = existingSamples == null && stacks.size >= limits.maxStackKeys
        val exceedsPerKey = existingSamples != null && existingSamples.size >= limits.maxStackSamplesPerKey
        val exceedsTotal = currentTotalStackSamples >= limits.maxTotalStackSamples
        val exceedsBytes = currentRetainedBytes + stackBytes > limits.maxRetainedBytes
        if (exceedsKeys || exceedsPerKey || exceedsTotal || exceedsBytes) {
            droppedStackSamplesCounter.incrementAndGet()
            return
        }
        val bucket = existingSamples ?: mutableListOf<Array<StackTraceElement>>().also { stacks[event] = it }
        bucket.add(stackFrames)
        currentTotalStackSamples += 1
        currentRetainedBytes += stackBytes
    }

    fun snapshotLogs(): List<TraceEvent> = synchronized(lock) { events.toList() }

    fun snapshotStackProfiles(): Map<TraceEvent, List<Array<StackTraceElement>>> =
        synchronized(lock) {
            stacks.mapValues { (_, list) -> list.toList() }
        }

    private fun estimateEventBytes(event: TraceEvent): Long {
        var bytes = EVENT_BASE_BYTES + event.syscallName.length.toLong() * BYTES_PER_CHAR
        for (path in event.paths) {
            bytes += STRING_HEADER_BYTES + path.length.toLong() * BYTES_PER_CHAR
        }
        if (event is TraceEvent.Generic) {
            bytes += event.args.size.toLong() * LONG_BYTES
        }
        val pathResolution = event.pathResolution
        if (pathResolution is PathResolution.Failed) {
            for (failure in pathResolution.failures) {
                bytes += STRING_HEADER_BYTES + failure.detail.length.toLong() * BYTES_PER_CHAR
            }
        } else if (pathResolution is PathResolution.Partial) {
            for (failure in pathResolution.failures) {
                bytes += STRING_HEADER_BYTES + failure.detail.length.toLong() * BYTES_PER_CHAR
            }
        }
        val connectResolution = event.connectResolution
        if (connectResolution is ConnectResolution.Failed) {
            bytes += STRING_HEADER_BYTES + connectResolution.detail.length.toLong() * BYTES_PER_CHAR
        }
        return bytes
    }

    private fun estimateStackBytes(stackFrames: Array<StackTraceElement>): Long {
        var bytes = STACK_ARRAY_HEADER_BYTES
        for (frame in stackFrames) {
            val fileNameLen = frame.fileName?.length ?: 0
            bytes +=
                STACK_FRAME_BASE_BYTES +
                (frame.className.length.toLong() + frame.methodName.length.toLong() + fileNameLen.toLong()) *
                BYTES_PER_CHAR
        }
        return bytes
    }

    private companion object {
        private const val EVENT_BASE_BYTES = 64L
        private const val STRING_HEADER_BYTES = 24L
        private const val BYTES_PER_CHAR = 2L
        private const val LONG_BYTES = 8L
        private const val STACK_ARRAY_HEADER_BYTES = 32L
        private const val STACK_FRAME_BASE_BYTES = 48L
    }
}
