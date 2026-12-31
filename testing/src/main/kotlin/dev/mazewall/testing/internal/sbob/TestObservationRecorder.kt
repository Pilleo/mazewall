@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.testing.internal.sbob

import dev.mazewall.ffi.DecodedOpenFlags
import dev.mazewall.ffi.DecodedSocketType
import dev.mazewall.ffi.OpenAccessMode
import dev.mazewall.ffi.OpenFlagBit
import dev.mazewall.ffi.SocketFamily
import dev.mazewall.ffi.SocketSemantics
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.sbob.core.ReconciledObservation
import dev.mazewall.sbob.core.RuntimeStackFrame
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import dev.mazewall.testing.api.SbobEscapeAssertionError
import dev.mazewall.testing.internal.testing.IoBoundaryEffectRules
import dev.mazewall.testing.internal.testing.IoSyscallObservation
import dev.mazewall.testing.internal.testing.ViolationDiagnostics
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * TOCTOU-safe recorder that captures scope-attributed [IoSyscallObservation]s from
 * `IoBoundaryEvaluator` and emits `:profiler` `ProfileDocument` v1 JSON without adding
 * extra JSON library dependencies to `:testing`.
 */
internal class TestObservationRecorder(
    private val arch: Arch = Arch.current(),
    private val maxRecordedEvents: Int = MAX_RECORDED_EVENTS,
) {
    private val pendingByNotif = ConcurrentHashMap<Long, RecordedEntry>()
    private val committed = ArrayList<RecordedEntry>()
    private val overflowMessage = AtomicReference<String?>(null)

    init {
        require(maxRecordedEvents > 0) { "maxRecordedEvents must be positive: $maxRecordedEvents" }
    }

    internal fun record(obs: IoSyscallObservation) {
        if (overflowMessage.get() != null) return
        val entry = buildEntry(obs) ?: return
        val notifId = obs.eventMeta.notifId
        if (notifId > 0L) {
            recordPending(notifId, entry)
        } else {
            appendCommitted(entry)
        }
    }

    private fun recordPending(
        notifId: Long,
        entry: RecordedEntry,
    ) {
        synchronized(pendingByNotif) {
            if (overflowMessage.get() != null) return
            if (pendingByNotif.size >= maxRecordedEvents && !pendingByNotif.containsKey(notifId)) {
                overflowMessage.compareAndSet(
                    null,
                    "TestObservationRecorder exceeded max limit of $maxRecordedEvents pending events",
                )
                return
            }
            pendingByNotif[notifId] = entry
        }
    }

    internal fun hasPending(notifId: Long): Boolean = notifId > 0L && pendingByNotif.containsKey(notifId)

    internal fun onCommit(
        notifId: Long,
        valid: Boolean,
        abortedByFault: Boolean = false,
    ) {
        val entry = pendingByNotif.remove(notifId) ?: return
        if (valid && !abortedByFault) {
            appendCommitted(entry)
        }
    }

    internal fun onInspectionExpired(notifId: Long) {
        pendingByNotif.remove(notifId)
    }

    internal fun toProfileDocumentJson(): String {
        overflowMessage.get()?.let { msg -> throw IllegalStateException(msg) }
        val snapshot = synchronized(committed) { committed.toList() }
        val fsWritePaths = LinkedHashSet<String>()
        val connectProtocols = LinkedHashMap<String, LinkedHashSet<String>>()
        for (entry in snapshot) {
            if (entry.isFsWrite) {
                fsWritePaths.addAll(entry.paths)
            }
            val endpoint = entry.connectEndpoint
            val proto = entry.transportProtocol
            if (entry.recordConnectProtocol && endpoint != null && proto != null) {
                connectProtocols.getOrPut(endpoint) { LinkedHashSet() }.add(proto)
            }
        }
        return buildString {
            append("{\"schemaVersion\":1,\"behavior\":{")
            append("\"fsWritePaths\":")
            appendStringArray(fsWritePaths.sorted())
            append(",\"sbobEvidence\":{\"connectProtocols\":{")
            appendConnectProtocols(connectProtocols)
            append("}},\"stackProfile\":[")
            snapshot.forEachIndexed { idx, entry ->
                if (idx > 0) append(',')
                appendStackEntry(entry)
            }
            append("]}}")
        }
    }

    private fun appendCommitted(entry: RecordedEntry) {
        synchronized(committed) {
            if (overflowMessage.get() != null) return
            if (committed.size >= maxRecordedEvents) {
                overflowMessage.compareAndSet(
                    null,
                    "TestObservationRecorder exceeded max limit of $maxRecordedEvents committed events",
                )
                return
            }
            committed.add(entry)
        }
    }

    private fun buildEntry(obs: IoSyscallObservation): RecordedEntry? =
        when (obs.syscall) {
            Syscall.OPEN,
            Syscall.OPENAT,
            Syscall.OPENAT2,
            -> buildOpenEntry(obs)
            in FS_WRITE_SYSCALLS -> buildFsWriteEntry(obs)
            in FS_READ_METADATA_SYSCALLS -> buildFsReadEntry(obs)
            in PROCESS_EXEC_SYSCALLS ->
                RecordedEntry(
                    syscall = obs.syscall.linuxName,
                    paths = listOfNotNull(obs.pathOperand),
                    stackTrace = captureFrames(obs),
                )
            in IO_URING_SYSCALLS ->
                RecordedEntry(
                    syscall = obs.syscall.linuxName,
                    stackTrace = captureFrames(obs),
                )
            Syscall.CONNECT -> buildConnectLikeEntry(obs, recordConnectProtocol = true)
            Syscall.BIND,
            Syscall.LISTEN,
            ->
                RecordedEntry(
                    syscall = obs.syscall.linuxName,
                    bindEndpoint = formatEndpoint(obs.fdMeta?.peer),
                    transportProtocol = resolveTransportProtocol(obs),
                    stackTrace = captureFrames(obs),
                )
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
            -> buildConnectLikeEntry(obs, recordConnectProtocol = false)
            in SEND_RECV_SYSCALLS -> buildConnectLikeEntry(obs, recordConnectProtocol = false)
            Syscall.SOCKETPAIR ->
                RecordedEntry(
                    syscall = obs.syscall.linuxName,
                    transportProtocol = resolveSocketpairProtocol(obs.eventMeta.socketpairDomain, obs.eventMeta.socketpairType),
                    stackTrace = captureFrames(obs),
                )
            else -> null
        }

    private fun buildOpenEntry(obs: IoSyscallObservation): RecordedEntry {
        val paths = listOfNotNull(obs.pathOperand?.takeIf(String::isNotEmpty) ?: obs.fdMeta?.path)
        val rawFlags = obs.eventMeta.openFlags
        val unreadable = obs.eventMeta.openFlagsUnreadable || (obs.syscall == Syscall.OPENAT2 && rawFlags == null)
        val decoded =
            when {
                unreadable ->
                    OpenEvidence(
                        value = null,
                        unknownSymbols = listOf(UNKNOWN_OPENAT2_SYMBOL),
                        isFsWrite = true,
                    )
                rawFlags == null ->
                    OpenEvidence(
                        value = null,
                        unknownSymbols = emptyList(),
                        isFsWrite = obs.eventMeta.hasPathWriteIntent,
                    )
                rawFlags < 0L ->
                    OpenEvidence(
                        value = rawFlags,
                        unknownSymbols = listOf(NEGATIVE_OPEN_FLAGS_SYMBOL),
                        isFsWrite = true,
                    )
                else -> decodeKnownFlags(rawFlags, obs.eventMeta.hasPathWriteIntent)
            }
        return RecordedEntry(
            syscall = obs.syscall.linuxName,
            paths = paths,
            openFlagsEvidenceValue = decoded.value,
            openFlagsUnknownSymbols = decoded.unknownSymbols,
            isFsWrite = decoded.isFsWrite,
            stackTrace = captureFrames(obs),
        )
    }

    private fun decodeKnownFlags(
        rawFlags: Long,
        fallbackWriteIntent: Boolean,
    ): OpenEvidence {
        val parsed = DecodedOpenFlags.decode(rawFlags, arch)
        val unknowns = ArrayList<String>(2)
        if (parsed.accessMode == OpenAccessMode.UNKNOWN) {
            unknowns.add("O_ACCMODE_3")
        }
        if (parsed.hasUnknownBits) {
            unknowns.add("UNKNOWN_0x${parsed.unknownBits.toString(HEX_RADIX)}")
        }
        val hasPathMutateBit =
            OpenFlagBit.CREAT in parsed.flags ||
                OpenFlagBit.TRUNC in parsed.flags ||
                OpenFlagBit.APPEND in parsed.flags ||
                OpenFlagBit.TMPFILE in parsed.flags
        val isWrite =
            when {
                unknowns.isNotEmpty() -> true
                parsed.isPathOnly -> hasPathMutateBit
                else -> parsed.isWrite || fallbackWriteIntent
            }
        return OpenEvidence(value = rawFlags, unknownSymbols = unknowns, isFsWrite = isWrite)
    }

    private fun buildFsWriteEntry(obs: IoSyscallObservation): RecordedEntry {
        val paths =
            listOfNotNull(obs.pathOperand, obs.secondaryPathOperand)
                .ifEmpty { listOfNotNull(obs.fdMeta?.path) }
                .distinct()
        return RecordedEntry(
            syscall = obs.syscall.linuxName,
            paths = paths,
            isFsWrite = true,
            stackTrace = captureFrames(obs),
        )
    }

    private fun buildFsReadEntry(obs: IoSyscallObservation): RecordedEntry =
        RecordedEntry(
            syscall = obs.syscall.linuxName,
            paths = listOfNotNull(obs.pathOperand?.takeIf(String::isNotEmpty) ?: obs.fdMeta?.path),
            stackTrace = captureFrames(obs),
        )

    private fun buildConnectLikeEntry(
        obs: IoSyscallObservation,
        recordConnectProtocol: Boolean,
    ): RecordedEntry =
        RecordedEntry(
            syscall = obs.syscall.linuxName,
            connectEndpoint = formatEndpoint(obs.fdMeta?.peer),
            transportProtocol = resolveTransportProtocol(obs),
            recordConnectProtocol = recordConnectProtocol,
            stackTrace = captureFrames(obs),
        )

    private fun formatEndpoint(peer: dev.mazewall.profiler.api.NetworkEndpoint?): String? {
        if (peer == null) return null
        val host = peer.host
        return if (host.startsWith("unix:") || host.startsWith("unix-abstract:") || host.startsWith("netlink:")) {
            host
        } else {
            peer.toString()
        }
    }

    private fun resolveTransportProtocol(obs: IoSyscallObservation): String? =
        when (IoBoundaryEffectRules.resolveSocketDomain(obs)) {
            SocketFamily.Unix -> "UNIX"
            SocketFamily.Netlink -> "NETLINK"
            SocketFamily.Inet,
            SocketFamily.Inet6,
            -> semanticsProtocol(SocketSemantics.fromRaw(obs.eventMeta.sockType))
            SocketFamily.Unspec,
            is SocketFamily.Unknown,
            -> null
        }

    private fun resolveSocketpairProtocol(
        rawDomain: Int,
        rawType: Int,
    ): String? =
        when (SocketFamily.fromRaw(rawDomain)) {
            SocketFamily.Unix -> "UNIX"
            SocketFamily.Netlink -> "NETLINK"
            SocketFamily.Inet,
            SocketFamily.Inet6,
            -> semanticsProtocol(DecodedSocketType.decode(rawType).semantics)
            SocketFamily.Unspec,
            is SocketFamily.Unknown,
            -> null
        }

    private fun semanticsProtocol(semantics: SocketSemantics): String? =
        when (semantics) {
            SocketSemantics.Stream -> "TCP"
            SocketSemantics.Datagram -> "UDP"
            SocketSemantics.Raw -> "RAW"
            SocketSemantics.Seqpacket -> "SEQPACKET"
            is SocketSemantics.Unknown -> null
        }

    private fun captureFrames(obs: IoSyscallObservation): List<RecordedFrame> {
        val raw = obs.eventMeta.stackProvider?.invoke() ?: obs.correlation.stackTrace
        if (raw.isEmpty()) return emptyList()
        return raw.map { frame ->
            RecordedFrame(
                className = frame.className,
                methodName = frame.methodName,
                fileName = frame.fileName,
                lineNumber = frame.lineNumber,
                bci = UNKNOWN_BCI,
            )
        }
    }

    private fun StringBuilder.appendConnectProtocols(protocols: Map<String, Set<String>>) {
        val sortedKeys = protocols.keys.sorted()
        sortedKeys.forEachIndexed { idx, endpoint ->
            if (idx > 0) append(',')
            appendJsonString(endpoint)
            append(':')
            appendStringArray(protocols.getValue(endpoint).sorted())
        }
    }

    private fun StringBuilder.appendStackEntry(entry: RecordedEntry) {
        append("{\"syscall\":")
        appendJsonString(entry.syscall)
        append(",\"paths\":")
        appendStringArray(entry.paths)
        entry.openFlagsEvidenceValue?.let { value ->
            append(",\"openFlagsEvidenceValue\":")
            append(value)
        }
        if (entry.openFlagsUnknownSymbols.isNotEmpty()) {
            append(",\"openFlagsUnknownSymbols\":")
            appendStringArray(entry.openFlagsUnknownSymbols)
        }
        entry.connectEndpoint?.let { ep ->
            append(",\"connectEndpoint\":")
            appendJsonString(ep)
        }
        entry.bindEndpoint?.let { ep ->
            append(",\"bindEndpoint\":")
            appendJsonString(ep)
        }
        entry.transportProtocol?.let { proto ->
            append(",\"transportProtocol\":")
            appendJsonString(proto)
        }
        append(",\"stackTrace\":[")
        entry.stackTrace.forEachIndexed { idx, frame ->
            if (idx > 0) append(',')
            append("{\"className\":")
            appendJsonString(frame.className)
            append(",\"methodName\":")
            appendJsonString(frame.methodName)
            append(",\"fileName\":")
            if (frame.fileName != null) appendJsonString(frame.fileName) else append("null")
            append(",\"lineNumber\":")
            append(frame.lineNumber)
            append(",\"bci\":")
            append(frame.bci)
            append('}')
        }
        append("]}")
    }

    private fun StringBuilder.appendStringArray(values: List<String>) {
        append('[')
        values.forEachIndexed { idx, value ->
            if (idx > 0) append(',')
            appendJsonString(value)
        }
        append(']')
    }

    private fun StringBuilder.appendJsonString(value: String) {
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
                    if (ch.code < FIRST_PRINTABLE_CONTROL_LIMIT) {
                        append("\\u")
                        append(ch.code.toString(HEX_RADIX).padStart(UNICODE_ESCAPE_WIDTH, '0'))
                    } else {
                        append(ch)
                    }
            }
        }
        append('"')
    }

    internal class OpenEvidence(
        val value: Long?,
        val unknownSymbols: List<String>,
        val isFsWrite: Boolean,
    )

    internal class RecordedFrame(
        val className: String,
        val methodName: String,
        val fileName: String?,
        val lineNumber: Int,
        val bci: Int,
    )

    internal class RecordedEntry(
        val syscall: String,
        val paths: List<String> = emptyList(),
        val openFlagsEvidenceValue: Long? = null,
        val openFlagsUnknownSymbols: List<String> = emptyList(),
        val connectEndpoint: String? = null,
        val bindEndpoint: String? = null,
        val transportProtocol: String? = null,
        val recordConnectProtocol: Boolean = false,
        val isFsWrite: Boolean = false,
        val stackTrace: List<RecordedFrame> = emptyList(),
    )

    internal companion object {
        private const val MAX_RECORDED_EVENTS = 100_000
        private const val UNKNOWN_BCI = -1
        private const val HEX_RADIX = 16
        private const val FIRST_PRINTABLE_CONTROL_LIMIT = 0x20
        private const val UNICODE_ESCAPE_WIDTH = 4
        private const val MAX_DISPLAYED_ESCAPES = 10
        private const val MAX_DISPLAYED_FRAMES = 12
        private const val UNKNOWN_OPENAT2_SYMBOL = "OPENAT2_UNREADABLE_OPEN_HOW"
        private const val NEGATIVE_OPEN_FLAGS_SYMBOL = "NEGATIVE_OPEN_FLAGS"

        private val FS_WRITE_SYSCALLS: Set<Syscall> =
            setOf(
                Syscall.CREAT,
                Syscall.UNLINK,
                Syscall.UNLINKAT,
                Syscall.RENAME,
                Syscall.RENAMEAT,
                Syscall.RENAMEAT2,
                Syscall.MKDIR,
                Syscall.MKDIRAT,
                Syscall.RMDIR,
                Syscall.TRUNCATE,
                Syscall.FTRUNCATE,
                Syscall.FALLOCATE,
                Syscall.COPY_FILE_RANGE,
                Syscall.CHMOD,
                Syscall.FCHMOD,
                Syscall.FCHMODAT,
                Syscall.FCHMODAT2,
                Syscall.CHOWN,
                Syscall.LCHOWN,
                Syscall.FCHOWN,
                Syscall.FCHOWNAT,
                Syscall.LINK,
                Syscall.LINKAT,
                Syscall.SYMLINK,
                Syscall.SYMLINKAT,
            )

        private val FS_READ_METADATA_SYSCALLS: Set<Syscall> =
            setOf(
                Syscall.STATX,
                Syscall.FSTATAT,
                Syscall.GETDENTS64,
            )

        private val PROCESS_EXEC_SYSCALLS: Set<Syscall> =
            setOf(
                Syscall.EXECVE,
                Syscall.EXECVEAT,
            )

        private val IO_URING_SYSCALLS: Set<Syscall> =
            setOf(
                Syscall.IO_URING_SETUP,
                Syscall.IO_URING_ENTER,
                Syscall.IO_URING_REGISTER,
            )

        private val SEND_RECV_SYSCALLS: Set<Syscall> =
            setOf(
                Syscall.SENDTO,
                Syscall.RECVFROM,
                Syscall.SENDMSG,
                Syscall.RECVMSG,
                Syscall.SENDMMSG,
                Syscall.RECVMMSG,
            )

        internal fun prewarmSample() {
            val recorder = TestObservationRecorder()
            val sample =
                IoSyscallObservation(
                    syscall = Syscall.OPENAT,
                    syscallNumber = 0,
                    fdMeta = null,
                    pathOperand = "/dev/null",
                    correlation =
                        dev.mazewall.testing.internal.testing.TaskCorrelation(
                            0L,
                            -1L,
                            "prewarm",
                            false,
                            false,
                            emptyList(),
                            "prewarm",
                        ),
                    offsetMillis = 0.0,
                    afterScopeClose = false,
                    isScopeAffiliated = true,
                    eventMeta =
                        dev.mazewall.testing.internal.testing.IoEventMeta(
                            tid = 0,
                            notifId = 1L,
                            stackProvider = { emptyList() },
                            effectMeta = dev.mazewall.testing.internal.testing
                                .IoEffectMeta(openFlags = 0L),
                        ),
                )
            recorder.record(sample)
            val _ = recorder.hasPending(1L)
            recorder.onCommit(1L, valid = true, abortedByFault = false)
            recorder.onInspectionExpired(2L)
        }

        internal fun enforceOrThrow(
            report: SinkSiteReconciliationReport,
            failOnOutOfModelEscape: Boolean,
            minPrimaryCoveragePercent: Double,
        ) {
            val hasEscapes = failOnOutOfModelEscape && report.outOfModelEscapes.isNotEmpty()
            val coverageFailed = report.primaryObservedCoveragePercent < minPrimaryCoveragePercent
            if (!hasEscapes && !coverageFailed) return
            val message =
                buildString {
                    if (hasEscapes) {
                        appendEscapeSummary(report)
                    }
                    if (coverageFailed) {
                        if (isNotEmpty()) append('\n')
                        appendCoverageSummary(report, minPrimaryCoveragePercent)
                    }
                }
            throw SbobEscapeAssertionError(message, report)
        }

        private fun StringBuilder.appendEscapeSummary(report: SinkSiteReconciliationReport) {
            append("SBoB reconciliation detected ")
            append(report.outOfModelEscapes.size)
            append(" out-of-model escape(s) for ")
            append(sanitizeField(report.jarName))
            append(" (non-governing report; policy_eligibility=false):")
            val shown = report.outOfModelEscapes.take(MAX_DISPLAYED_ESCAPES)
            for ((idx, escape) in shown.withIndex()) {
                append("\n  [")
                append(idx + 1)
                append("] ")
                append(sanitizeField(escape.syscall))
                append(' ')
                append(escape.resources.joinToString(prefix = "[", postfix = "]") { sanitizeField(it) })
                append(" reason=")
                append(sanitizeField(escape.reason))
                appendFrozenStack(escape)
            }
            val omitted = report.outOfModelEscapes.size - shown.size
            if (omitted > 0) {
                append("\n  ... ")
                append(omitted)
                append(" more escape(s) omitted")
            }
        }

        private fun StringBuilder.appendFrozenStack(escape: ReconciledObservation.OutOfModelEscape) {
            if (escape.rawStack.isEmpty()) {
                append("\n      at <empty frozen stack>")
                return
            }
            val frames = escape.rawStack.take(MAX_DISPLAYED_FRAMES)
            for (frame in frames) {
                append("\n      at ")
                append(sanitizeField(formatFrame(frame)))
            }
            val omitted = escape.rawStack.size - frames.size
            if (omitted > 0) {
                append("\n      ... ")
                append(omitted)
                append(" more frame(s) omitted")
            }
        }

        private fun StringBuilder.appendCoverageSummary(
            report: SinkSiteReconciliationReport,
            requiredPercent: Double,
        ) {
            val actual = String.format(Locale.ROOT, "%.1f", report.primaryObservedCoveragePercent)
            val required = String.format(Locale.ROOT, "%.1f", requiredPercent)
            append("SBoB primary sink-site coverage ")
            append(actual)
            append("% (")
            append(report.primaryObservedCount)
            append('/')
            append(report.primaryTotalCount)
            append(") is below required minimum ")
            append(required)
            append('%')
            if (report.unexercisedPrimarySites.isNotEmpty()) {
                append("; unexercised primary site IDs: ")
                append(report.unexercisedPrimarySites.joinToString(", ") { sanitizeField(it.id) })
            }
        }

        private fun formatFrame(frame: RuntimeStackFrame): String {
            val fileName = frame.fileName
            val location =
                when {
                    fileName != null && frame.lineNumber >= 0 -> "$fileName:${frame.lineNumber}"
                    fileName != null -> fileName
                    else -> "Unknown Source"
                }
            return "${frame.className}.${frame.methodName}($location)"
        }

        private fun sanitizeField(raw: String): String = ViolationDiagnostics.sanitizeAsciiText(raw)
    }
}
