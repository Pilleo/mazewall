@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.kernelhound.sbob.internal

import dev.mazewall.kernelhound.spi.ObservationSink
import dev.mazewall.kernelhound.spi.ObservedSyscallEvent
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.syscall.Syscall
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * TOCTOU-safe recorder that captures scope-attributed [ObservedSyscallEvent]s from
 * `:kernelhound` and emits `:profiler` `ProfileDocument` v1 JSON without extra JSON dependencies.
 */
internal class TestObservationRecorder(
    private val maxRecordedEvents: Int = MAX_RECORDED_EVENTS,
) : ObservationSink {
    private val pendingByNotif = ConcurrentHashMap<Long, RecordedEntry>()
    private val committed = ArrayList<RecordedEntry>()
    private val overflowMessage = AtomicReference<String?>(null)

    init {
        require(maxRecordedEvents > 0) { "maxRecordedEvents must be positive: $maxRecordedEvents" }
    }

    override fun record(event: ObservedSyscallEvent) {
        if (overflowMessage.get() != null) return
        val entry = buildEntry(event) ?: return
        val notifId = event.notifId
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

    override fun hasPending(notifId: Long): Boolean = notifId > 0L && pendingByNotif.containsKey(notifId)

    override fun onCommit(
        notifId: Long,
        valid: Boolean,
        abortedByFault: Boolean,
    ) {
        val entry = pendingByNotif.remove(notifId) ?: return
        if (valid && !abortedByFault) {
            appendCommitted(entry)
        }
    }

    override fun onInspectionExpired(notifId: Long) {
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

    private fun buildEntry(event: ObservedSyscallEvent): RecordedEntry? =
        when (event.syscall) {
            Syscall.OPEN,
            Syscall.OPENAT,
            Syscall.OPENAT2,
            -> buildOpenEntry(event)
            in FS_WRITE_SYSCALLS -> buildFsWriteEntry(event)
            in FS_READ_METADATA_SYSCALLS -> buildFsReadEntry(event)
            in PROCESS_EXEC_SYSCALLS ->
                RecordedEntry(
                    syscall = event.syscall.linuxName,
                    paths = listOfNotNull(event.pathOperand),
                    stackTrace = captureFrames(event),
                )
            in IO_URING_SYSCALLS ->
                RecordedEntry(
                    syscall = event.syscall.linuxName,
                    stackTrace = captureFrames(event),
                )
            Syscall.CONNECT -> buildConnectLikeEntry(event, recordConnectProtocol = true)
            Syscall.BIND,
            Syscall.LISTEN,
            ->
                RecordedEntry(
                    syscall = event.syscall.linuxName,
                    bindEndpoint = formatEndpoint(event.peer),
                    transportProtocol = resolveTransportProtocol(event.socketDomainRaw, event.sockTypeRaw),
                    stackTrace = captureFrames(event),
                )
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
            in SEND_RECV_SYSCALLS,
            -> buildConnectLikeEntry(event, recordConnectProtocol = false)
            Syscall.SOCKETPAIR ->
                RecordedEntry(
                    syscall = event.syscall.linuxName,
                    transportProtocol = resolveTransportProtocol(event.socketpairDomain, event.socketpairType and SOCK_TYPE_MASK),
                    stackTrace = captureFrames(event),
                )
            else -> null
        }

    private fun buildOpenEntry(event: ObservedSyscallEvent): RecordedEntry {
        val paths = listOfNotNull(event.pathOperand?.takeIf(String::isNotEmpty) ?: event.fdPath)
        val rawFlags = event.openFlags
        val unreadable = event.openFlagsUnreadable || (event.syscall == Syscall.OPENAT2 && rawFlags == null)
        val (value, unknowns, isWrite) =
            when {
                unreadable -> Triple(null, listOf(UNKNOWN_OPENAT2_SYMBOL), true)
                rawFlags == null -> Triple(null, emptyList(), event.hasPathWriteIntent)
                rawFlags < 0L -> Triple(rawFlags, listOf(NEGATIVE_OPEN_FLAGS_SYMBOL), true)
                else -> {
                    val accMode = (rawFlags and O_ACCMODE_MASK).toInt()
                    val isAccWrite = accMode == O_WRONLY || accMode == O_RDWR
                    val unknownList = if (accMode == O_ACCMODE_INVALID) listOf("O_ACCMODE_3") else emptyList()
                    val hasMutate = (rawFlags and (O_CREAT or O_TRUNC or O_APPEND)) != 0L
                    Triple(rawFlags, unknownList, unknownList.isNotEmpty() || isAccWrite || hasMutate || event.hasPathWriteIntent)
                }
            }
        return RecordedEntry(
            syscall = event.syscall.linuxName,
            paths = paths,
            openFlagsEvidenceValue = value,
            openFlagsUnknownSymbols = unknowns,
            isFsWrite = isWrite,
            stackTrace = captureFrames(event),
        )
    }

    private fun buildFsWriteEntry(event: ObservedSyscallEvent): RecordedEntry {
        val paths =
            listOfNotNull(event.pathOperand, event.secondaryPathOperand)
                .ifEmpty { listOfNotNull(event.fdPath) }
                .distinct()
        return RecordedEntry(
            syscall = event.syscall.linuxName,
            paths = paths,
            isFsWrite = true,
            stackTrace = captureFrames(event),
        )
    }

    private fun buildFsReadEntry(event: ObservedSyscallEvent): RecordedEntry =
        RecordedEntry(
            syscall = event.syscall.linuxName,
            paths = listOfNotNull(event.pathOperand?.takeIf(String::isNotEmpty) ?: event.fdPath),
            stackTrace = captureFrames(event),
        )

    private fun buildConnectLikeEntry(
        event: ObservedSyscallEvent,
        recordConnectProtocol: Boolean,
    ): RecordedEntry =
        RecordedEntry(
            syscall = event.syscall.linuxName,
            connectEndpoint = formatEndpoint(event.peer),
            transportProtocol = resolveTransportProtocol(event.socketDomainRaw, event.sockTypeRaw),
            recordConnectProtocol = recordConnectProtocol,
            stackTrace = captureFrames(event),
        )

    private fun formatEndpoint(peer: NetworkEndpoint?): String? {
        if (peer == null) return null
        val host = peer.host
        return if (host.startsWith("unix:") || host.startsWith("unix-abstract:") || host.startsWith("netlink:")) {
            host
        } else {
            peer.toString()
        }
    }

    private fun resolveTransportProtocol(
        domain: Int,
        sockType: Int,
    ): String? =
        when (domain) {
            AF_UNIX -> "UNIX"
            AF_NETLINK -> "NETLINK"
            AF_INET, AF_INET6 ->
                when (sockType and SOCK_TYPE_MASK) {
                    SOCK_STREAM -> "TCP"
                    SOCK_DGRAM -> "UDP"
                    SOCK_RAW -> "RAW"
                    SOCK_SEQPACKET -> "SEQPACKET"
                    else -> null
                }
            else -> null
        }

    private fun captureFrames(event: ObservedSyscallEvent): List<RecordedFrame> {
        val raw = event.stackProvider()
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

    private fun StringBuilder.appendJsonString(raw: String) {
        append('"')
        for (ch in raw) {
            when {
                ch == '"' -> append("\\\"")
                ch == '\\' -> append("\\\\")
                ch == '\b' -> append("\\b")
                ch == '\u000C' -> append("\\f")
                ch == '\n' -> append("\\n")
                ch == '\r' -> append("\\r")
                ch == '\t' -> append("\\t")
                ch.code < JSON_CONTROL_LIMIT -> append("\\u%04x".format(ch.code))
                else -> append(ch)
            }
        }
        append('"')
    }

    private class RecordedFrame(
        val className: String,
        val methodName: String,
        val fileName: String?,
        val lineNumber: Int,
        val bci: Int,
    )

    private class RecordedEntry(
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

    private companion object {
        private const val MAX_RECORDED_EVENTS = 100_000
        private const val UNKNOWN_BCI = -1
        private const val JSON_CONTROL_LIMIT = 0x20
        private const val UNKNOWN_OPENAT2_SYMBOL = "OPENAT2_UNREADABLE_OPEN_HOW"
        private const val NEGATIVE_OPEN_FLAGS_SYMBOL = "NEGATIVE_OPEN_FLAGS"
        private const val O_ACCMODE_MASK = 0x3L
        private const val O_WRONLY = 1
        private const val O_RDWR = 2
        private const val O_ACCMODE_INVALID = 3
        private const val O_CREAT = 0x40L
        private const val O_TRUNC = 0x200L
        private const val O_APPEND = 0x400L
        private const val AF_UNIX = 1
        private const val AF_INET = 2
        private const val AF_INET6 = 10
        private const val AF_NETLINK = 16
        private const val SOCK_TYPE_MASK = 0xF
        private const val SOCK_STREAM = 1
        private const val SOCK_DGRAM = 2
        private const val SOCK_RAW = 3
        private const val SOCK_SEQPACKET = 5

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
    }
}
