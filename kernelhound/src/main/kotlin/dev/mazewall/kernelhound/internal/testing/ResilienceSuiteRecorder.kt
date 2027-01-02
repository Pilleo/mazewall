package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.FaultInjectionArrival
import dev.mazewall.kernelhound.api.KernelViolation
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

// @ref: docs/architecture/proposal-testing-profiler.md

private const val JSON_HEX_RADIX = 16
private const val JSON_FIRST_PRINTABLE_CONTROL_LIMIT = 0x20
private const val JSON_UNICODE_ESCAPE_WIDTH = 4

/**
 * Shared zero-dependency JSON string escaping helper used by both [ResilienceSuiteRecorder]
 * and `TestObservationRecorder`.
 */
internal fun StringBuilder.appendJsonString(value: String) {
    append('"')
    for (ch in value) {
        when (ch) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\b' -> append("\\b")
            '\u000C' -> append("\\f")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else ->
                if (ch.code < JSON_FIRST_PRINTABLE_CONTROL_LIMIT) {
                    append("\\u")
                    append(ch.code.toString(JSON_HEX_RADIX).padStart(JSON_UNICODE_ESCAPE_WIDTH, '0'))
                } else {
                    append(ch)
                }
        }
    }
    append('"')
}

/**
 * Passive, opt-in JSONL suite event recorder for `:kernelhound` resilience telemetry.
 *
 * Enabled via `-Dmazewall.kernelhound.resilience.out=<basePath>`. When unset, [activeOrNull]
 * returns `null` with a single volatile read (zero allocations, zero I/O).
 *
 * Writes `<basePath>-<pid>.jsonl` on single-flush shutdown with `schemaVersion: 1` and
 * `policyEligibility: false`. Observations are bounded to `maxObservations` (dropping newest
 * on overflow with `truncated: true`), while structural records (`scope_open`, `scope_close`,
 * `fault_delivered`, `violation`) are never dropped.
 */
internal class ResilienceSuiteRecorder internal constructor(
    private val config: ResilienceRecorderConfig,
) {
    internal constructor(
        outputPath: Path?,
        pid: Long,
        maxObservations: Int = ResilienceRecorderMachine.MAX_OBSERVATIONS,
    ) : this(ResilienceRecorderConfig(outputPath, pid, maxObservations))

    private val lock = Any()
    private val pendingByNotif = ConcurrentHashMap<Long, String>()
    private val buffer =
        RecorderBuffer(
            phase = if (config.outputPath != null) ResilienceRecorderPhase.Active else ResilienceRecorderPhase.Disabled,
        )

    init {
        require(config.maxObservations > 0) { "maxObservations must be positive: ${config.maxObservations}" }
    }

    internal val resolvedOutputPath: Path?
        get() = config.outputPath

    internal fun recordScopeOpen(
        scopeId: Long,
        scopeName: String,
        forbidFdLeaks: Boolean,
        forbidThreadLeaks: Boolean,
        forbidNativeThreadLeaks: Boolean = false,
    ) {
        if (config.outputPath == null) return
        val json =
            buildString {
                append("{\"schemaVersion\":")
                append(SCHEMA_VERSION)
                append(",\"type\":\"scope_open\",\"policyEligibility\":false,\"scopeId\":")
                append(scopeId)
                append(",\"scopeName\":")
                appendJsonString(scopeName)
                append(",\"forbidFdLeaks\":")
                append(forbidFdLeaks)
                append(",\"forbidThreadLeaks\":")
                append(forbidThreadLeaks)
                append(",\"forbidNativeThreadLeaks\":")
                append(forbidNativeThreadLeaks)
                append('}')
            }
        appendStructural(json)
    }

    internal fun recordScopeClose(
        scopeId: Long,
        scopeName: String,
    ) {
        if (config.outputPath == null) return
        val json =
            buildString {
                append("{\"schemaVersion\":")
                append(SCHEMA_VERSION)
                append(",\"type\":\"scope_close\",\"policyEligibility\":false,\"scopeId\":")
                append(scopeId)
                append(",\"scopeName\":")
                appendJsonString(scopeName)
                append('}')
            }
        appendStructural(json)
    }

    internal fun recordObservation(
        scopeId: Long,
        obs: IoSyscallObservation,
    ) {
        if (config.outputPath == null) return
        if (isSuppressedSynthetic(scopeId, obs.eventMeta.tid)) return
        val json = encodeObservationJson(scopeId, obs)
        val notifId = obs.eventMeta.notifId
        if (notifId > 0L) {
            pendingByNotif[notifId] = json
        } else {
            appendObservation(json)
        }
    }

    internal fun hasPending(notifId: Long): Boolean = notifId > 0L && pendingByNotif.containsKey(notifId)

    internal fun onCommit(
        notifId: Long,
        valid: Boolean,
        abortedByFault: Boolean = false,
    ) {
        val json = pendingByNotif.remove(notifId) ?: return
        if (valid && !abortedByFault) {
            appendObservation(json)
        }
    }

    internal fun onInspectionExpired(notifId: Long) {
        pendingByNotif.remove(notifId)
    }

    internal fun recordFaultDelivered(
        scopeId: Long,
        arrival: FaultInjectionArrival,
    ) {
        if (config.outputPath == null) return
        if (isSuppressedSynthetic(scopeId, arrival.tid)) return
        val json =
            buildString {
                append("{\"schemaVersion\":")
                append(SCHEMA_VERSION)
                append(",\"type\":\"fault_delivered\",\"policyEligibility\":false,\"scopeId\":")
                append(scopeId)
                append(",\"syscall\":")
                appendJsonString(arrival.syscallName)
                append(",\"errno\":")
                append(arrival.errno)
                append(",\"errnoName\":")
                appendJsonString(arrival.errnoName)
                append(",\"tid\":")
                append(arrival.tid)
                append(",\"threadName\":")
                appendJsonString(arrival.threadName)
                append(",\"isVirtual\":")
                append(arrival.isVirtualThread)
                arrival.target?.let { target ->
                    append(",\"target\":")
                    appendJsonString(target)
                }
                arrival.matchedFrame?.let { frame ->
                    append(",\"matchedFrame\":")
                    appendJsonString(frame)
                }
                append('}')
            }
        appendStructural(json)
    }

    internal fun recordViolation(
        scopeId: Long,
        violation: KernelViolation,
    ) {
        if (config.outputPath == null) return
        if (isSuppressedSynthetic(scopeId, violation.tid)) return
        val json =
            buildString {
                append("{\"schemaVersion\":")
                append(SCHEMA_VERSION)
                append(",\"type\":\"violation\",\"policyEligibility\":false,\"scopeId\":")
                append(scopeId)
                append(",\"rule\":")
                appendJsonString(violation.rule.name)
                append(",\"syscall\":")
                appendJsonString(violation.syscallName)
                append(",\"syscallNumber\":")
                append(violation.syscallNumber)
                append(",\"tid\":")
                append(violation.tid)
                append(",\"afterScopeClose\":")
                append(violation.afterScopeClose)
                append(",\"detail\":")
                appendJsonString(violation.detail)
                append('}')
            }
        appendStructural(json)
    }

    /**
     * Flushes all buffered events to `<basePath>-<pid>.jsonl` at most once.
     *
     * Snapshots state under [lock] and performs disk I/O outside the lock. Any [IOException] is
     * logged to stderr without masking test assertions.
     */
    internal fun flush(): Boolean {
        val target = config.outputPath ?: return false
        val snapshot = snapshotAndMarkFlushed()
        return snapshot != null && writeSnapshot(target, renderJsonl(snapshot))
    }

    private fun snapshotAndMarkFlushed(): FlushSnapshot? =
        synchronized(lock) {
            if (!ResilienceRecorderMachine.canFlush(buffer.phase)) return null
            buffer.phase = ResilienceRecorderMachine.flush(buffer.phase)
            pendingByNotif.clear()
            FlushSnapshot(
                structural = buffer.structuralRecords.toList(),
                observations = buffer.observations.toList(),
                droppedObservationCount = buffer.droppedObservationCount,
            )
        }

    private fun renderJsonl(snapshot: FlushSnapshot): String {
        val out = StringBuilder()
        var sIdx = 0
        var oIdx = 0
        while (sIdx < snapshot.structural.size && oIdx < snapshot.observations.size) {
            val s = snapshot.structural[sIdx]
            val o = snapshot.observations[oIdx]
            if (s.seq <= o.seq) {
                out.append(s.json).append('\n')
                sIdx++
            } else {
                out.append(o.json).append('\n')
                oIdx++
            }
        }
        while (sIdx < snapshot.structural.size) {
            out.append(snapshot.structural[sIdx].json).append('\n')
            sIdx++
        }
        while (oIdx < snapshot.observations.size) {
            out.append(snapshot.observations[oIdx].json).append('\n')
            oIdx++
        }
        out
            .append("{\"schemaVersion\":")
            .append(SCHEMA_VERSION)
            .append(",\"type\":\"session_end\",\"policyEligibility\":false,\"pid\":")
            .append(config.pid)
            .append(",\"truncated\":")
            .append(snapshot.droppedObservationCount > 0L)
            .append(",\"droppedObservationCount\":")
            .append(snapshot.droppedObservationCount)
            .append("}\n")
        return out.toString()
    }

    private fun writeSnapshot(
        target: Path,
        payload: String,
    ): Boolean =
        try {
            target.parent?.let { parent -> Files.createDirectories(parent) }
            Files.writeString(target, payload, StandardCharsets.UTF_8)
            true
        } catch (ex: IOException) {
            val reason = ex.message ?: ex.javaClass.simpleName
            System.err.println("ResilienceSuiteRecorder: failed to write $target: $reason")
            false
        }

    private fun appendStructural(json: String) {
        synchronized(lock) {
            when (ResilienceRecorderMachine.evaluateStructuralRecord(buffer.phase)) {
                StructuralRecordDecision.Accept ->
                    buffer.structuralRecords.add(SequencedJsonLine(seq = ++buffer.seqCounter, json = json))
                StructuralRecordDecision.Ignore -> Unit
            }
        }
    }

    private fun appendObservation(json: String) {
        synchronized(lock) {
            val decision = ResilienceRecorderMachine.evaluateObservation(buffer.phase, buffer.observations.size, config.maxObservations)
            buffer.phase = ResilienceRecorderMachine.nextPhaseAfterObservation(buffer.phase, decision)
            when (decision) {
                ObservationRecordDecision.Accept ->
                    buffer.observations.add(SequencedJsonLine(seq = ++buffer.seqCounter, json = json))
                ObservationRecordDecision.OverflowAndDrop ->
                    buffer.droppedObservationCount++
                ObservationRecordDecision.Drop ->
                    if (ResilienceRecorderMachine.isTruncated(buffer.phase)) {
                        buffer.droppedObservationCount++
                    }
            }
        }
    }

    internal data class ResilienceRecorderConfig(
        val outputPath: Path?,
        val pid: Long,
        val maxObservations: Int,
    )

    private class RecorderBuffer(
        var phase: ResilienceRecorderPhase,
        var seqCounter: Long = 0L,
        val structuralRecords: ArrayList<SequencedJsonLine> = ArrayList(),
        val observations: ArrayList<SequencedJsonLine> = ArrayList(),
        var droppedObservationCount: Long = 0L,
    )

    private class SequencedJsonLine(
        val seq: Long,
        val json: String,
    )

    private class FlushSnapshot(
        val structural: List<SequencedJsonLine>,
        val observations: List<SequencedJsonLine>,
        val droppedObservationCount: Long,
    )

    private fun encodeObservationJson(
        scopeId: Long,
        obs: IoSyscallObservation,
    ): String =
        buildString {
            append("{\"schemaVersion\":")
            append(SCHEMA_VERSION)
            append(",\"type\":\"observation\",\"policyEligibility\":false,\"scopeId\":")
            append(scopeId)
            append(",\"syscall\":")
            appendJsonString(obs.syscall.linuxName)
            append(",\"syscallNumber\":")
            append(obs.syscallNumber)
            append(",\"tid\":")
            append(obs.eventMeta.tid)
            append(",\"logicalThreadId\":")
            append(obs.correlation.logicalThreadId)
            append(",\"isVirtual\":")
            append(obs.correlation.isVirtual)
            append(",\"afterScopeClose\":")
            append(obs.afterScopeClose)
            obs.pathOperand?.let { p ->
                append(",\"path\":")
                appendJsonString(p)
            }
            obs.secondaryPathOperand?.let { p ->
                append(",\"secondaryPath\":")
                appendJsonString(p)
            }
            obs.fdMeta?.kind?.name?.let { k ->
                append(",\"fdKind\":")
                appendJsonString(k)
            }
            val rawFrames = obs.eventMeta.stackProvider?.invoke() ?: obs.correlation.stackTrace
            val frames = selectObservationFrames(rawFrames)
            if (frames.isNotEmpty()) {
                append(",\"stackTrace\":[")
                frames.forEachIndexed { idx, frame ->
                    if (idx > 0) append(',')
                    append("{\"className\":")
                    appendJsonString(frame.className)
                    append(",\"methodName\":")
                    appendJsonString(frame.methodName)
                    append(",\"fileName\":")
                    val fileName = frame.fileName
                    if (fileName != null) appendJsonString(fileName) else append("null")
                    append(",\"lineNumber\":")
                    append(frame.lineNumber)
                    append('}')
                }
                append(']')
            }
            append('}')
        }

    internal companion object {
        const val OUTPUT_PROPERTY: String = "mazewall.kernelhound.resilience.out"
        const val SCHEMA_VERSION: Int = 1
        private const val MAX_OBSERVATION_FRAMES: Int = 32
        private const val IMMEDIATE_OBSERVATION_FRAMES: Int = 4

        private val JDK_OR_MAZEWALL_FRAME_PREFIXES: List<String> =
            listOf(
                "java.",
                "javax.",
                "sun.",
                "com.sun.",
                "jdk.",
                "dev.mazewall.kernelhound.",
            )

        private val suppressionDepth: ThreadLocal<Int> = ThreadLocal.withInitial { 0 }
        private val shutdownHookRegistered = AtomicBoolean(false)

        @Volatile
        internal var activeOrNull: ResilienceSuiteRecorder? = createFromSystemProperty()
            private set

        init {
            val _ = registerShutdownHookIfActive()
        }

        internal val activeSink: (Long, FaultInjectionArrival) -> Unit = { scopeId, arrival ->
            activeOrNull?.recordFaultDelivered(scopeId, arrival)
        }

        internal inline fun <T> withSuppressedRecording(block: () -> T): T {
            suppressionDepth.set(suppressionDepth.get() + 1)
            return try {
                block()
            } finally {
                val next = suppressionDepth.get() - 1
                if (next <= 0) {
                    suppressionDepth.remove()
                } else {
                    suppressionDepth.set(next)
                }
            }
        }

        internal fun isSuppressedSynthetic(
            scopeId: Long,
            tid: Int,
        ): Boolean = suppressionDepth.get() > 0 || (scopeId == 0L && tid == 0)

        internal fun selectObservationFrames(rawFrames: List<StackTraceElement>): List<StackTraceElement> {
            if (rawFrames.isEmpty()) return emptyList()
            val selected = ArrayList<StackTraceElement>(minOf(rawFrames.size, MAX_OBSERVATION_FRAMES))
            for ((index, frame) in rawFrames.withIndex()) {
                if (selected.size >= MAX_OBSERVATION_FRAMES) break
                val isImmediate = index < IMMEDIATE_OBSERVATION_FRAMES
                val isAppFrame = JDK_OR_MAZEWALL_FRAME_PREFIXES.none { frame.className.startsWith(it) }
                if (isImmediate || isAppFrame) {
                    selected.add(frame)
                }
            }
            return selected
        }

        internal fun registerShutdownHookIfActive(
            recorder: ResilienceSuiteRecorder? = activeOrNull,
            flag: AtomicBoolean = shutdownHookRegistered,
            register: (Thread) -> Unit = { hook ->
                try {
                    Runtime.getRuntime().addShutdownHook(hook)
                } catch (_: IllegalStateException) {
                    // JVM shutdown already in progress.
                }
            },
        ): Boolean {
            if (recorder == null) return false
            if (!flag.compareAndSet(false, true)) return false
            val hook = Thread({ val _ = recorder.flush() }, "mazewall-resilience-recorder-flush")
            register(hook)
            return true
        }

        internal fun fromBasePath(
            basePath: String,
            pid: Long = ProcessHandle.current().pid(),
            maxObservations: Int = ResilienceRecorderMachine.MAX_OBSERVATIONS,
        ): ResilienceSuiteRecorder =
            ResilienceSuiteRecorder(
                outputPath = Path.of("$basePath-$pid.jsonl"),
                pid = pid,
                maxObservations = maxObservations,
            )

        internal fun createFromSystemProperty(
            basePath: String? = System.getProperty(OUTPUT_PROPERTY),
            pid: Long = ProcessHandle.current().pid(),
        ): ResilienceSuiteRecorder? {
            val trimmed = basePath?.trim().orEmpty()
            if (trimmed.isEmpty()) return null
            return fromBasePath(trimmed, pid)
        }

        internal fun flushIfConfigured(): Boolean = activeOrNull?.flush() ?: false
    }
}
