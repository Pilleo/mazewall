package io.mazewall.profiler.api

import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.profiler.internal.ProfilerSyscallCatalog
import java.util.Locale

private fun defaultOpenFlagsEvidence(
    syscallName: String,
    flags: Long,
): OpenFlagsEvidence =
    if (syscallName.equals("OPENAT2", ignoreCase = true)) {
        OpenFlagsEvidence.Incomplete(0L, setOf("open_how.flags"))
    } else {
        OpenFlagsEvidence.Complete(flags)
    }

/** A syscall identity that keeps forward-compatible names explicit. */
internal sealed interface ObservedSyscall {
    data class Known(
        val syscall: Syscall,
    ) : ObservedSyscall

    data class Unknown(
        val raw: String,
    ) : ObservedSyscall

    companion object {
        @JvmStatic
        fun parse(raw: String): ObservedSyscall =
            try {
                Known(Syscall.valueOf(raw.uppercase(Locale.ROOT)))
            } catch (_: IllegalArgumentException) {
                Unknown(raw)
            }
    }
}

/** Linux socket address-family values, including future or platform-specific values. */
internal sealed interface AddressFamily {
    enum class Known : AddressFamily {
        INET,
        INET6,
    }

    data class Unknown(
        val raw: Int,
    ) : AddressFamily

    companion object {
        internal const val INET_RAW: Int = 2
        internal const val INET6_RAW: Int = 10

        @JvmStatic
        fun fromRaw(raw: Int): AddressFamily =
            when (raw) {
                INET_RAW -> Known.INET
                INET6_RAW -> Known.INET6
                else -> Unknown(raw)
            }
    }
}

/** Raw socket type bits remain available while preventing accidental protocol mixing. */
@JvmInline
internal value class SocketType(
    val raw: Int,
)

/** Raw IP protocol numbers remain available while preventing accidental socket-type mixing. */
@JvmInline
internal value class IpProtocol(
    val raw: Int,
)

/** Linux `mmap(2)` protection bits kept distinct from unrelated integer arguments. */
@JvmInline
internal value class MmapProtection(
    val bits: Int,
) {
    val allowsExecution: Boolean get() = bits and EXECUTE_BIT != 0

    private companion object {
        private const val EXECUTE_BIT = 0x04
    }
}

/** Linux `mmap(2)` mapping flags kept distinct from protection bits and descriptors. */
@JvmInline
internal value class MmapFlags(
    val bits: Int,
)

/** The raw `mmap(2)` descriptor argument; `-1` is valid for anonymous mappings. */
@JvmInline
internal value class MmapFileDescriptor(
    val value: Int,
)

/** Optional JVM bytecode metadata attached to a captured stack frame. */
internal data class StackFrameDetail(
    val descriptor: String? = null,
    val bci: Long? = null,
)

/**
 * A semantic, polymorphic representation of a trapped system call.
 *
 * Instead of raw register arrays, this hierarchy provides named, typed properties
 * for syscall parameters, eliminating brittle index-based access in the analysis engine.
 *
 * ### ⚠️ FFM Memory Safety & Lifetime Invariant:
 * To prevent memory segment lifetime leaks, high GC pressure, and native memory leaks,
 * all data from foreign function and memory (FFM) `MemorySegment` objects (such as path strings
 * or raw register structs) **must be fully materialized into JVM heap objects** (e.g., standard
 * [String], [LongArray], [List], etc.) before crossing the [TraceEvent] boundary into the compiler or logger.
 * No `MemorySegment` references, slices, or views of off-heap memory may escape or be stored within
 * any [TraceEvent] instance.
 */
internal sealed class TraceEvent {
    private data class TraceEventEvidence(
        val pathResolution: PathResolution? = null,
        val connect: ConnectResolution? = null,
        val execArgv: ExecArgvResolution? = null,
        val openerExecutable: String? = null,
        val transportProtocol: io.mazewall.profiler.compiler.ObservedTransportProtocol? = null,
    )

    abstract val tid: Tid
    abstract val syscallName: String
    abstract val stackTrace: List<String>?
    val observedSyscall: ObservedSyscall get() = ObservedSyscall.parse(syscallName)

    /**
     * List of filesystem paths associated with this event.
     * Defaults to empty for non-file syscalls.
     */
    open val paths: List<String> get() = emptyList()

    private var evidence: TraceEventEvidence = TraceEventEvidence()

    @Volatile
    private var stackFrameDetailsStorage: List<StackFrameDetail>? = null
    internal val connectResolution: ConnectResolution get() = evidence.connect ?: legacyConnectResolution(syscallName)
    internal val execArgvResolution: ExecArgvResolution get() = evidence.execArgv ?: legacyExecArgvResolution(syscallName)
    internal val openerExecutableInternal: String? get() = evidence.openerExecutable
    internal var transportProtocol: io.mazewall.profiler.compiler.ObservedTransportProtocol?
        get() = evidence.transportProtocol
        set(value) {
            evidence = evidence.copy(transportProtocol = value)
        }

    /** Typed collector evidence, or the explicitly lossy legacy-constructor projection. */
    val pathResolution: PathResolution get() = evidence.pathResolution ?: legacyPathResolution(syscallName, paths)

    /** Copies attach immutable evidence before publishing the newly constructed event. */
    protected fun <E : TraceEvent> copyEvidenceTo(copy: E): E {
        val current = evidence
        var copiedEvidence = (copy as TraceEvent).evidence
        if (copy.syscallName == syscallName && copy.paths == paths) {
            copiedEvidence =
                copiedEvidence.copy(
                    pathResolution = current.pathResolution,
                    openerExecutable = current.openerExecutable,
                )
        }
        if (this is Exec && copy is Exec && copy.syscallName == syscallName && copy.path == path) {
            copiedEvidence = copiedEvidence.copy(execArgv = current.execArgv)
        }
        if (this is Generic && copy is Generic && copy.syscallName == syscallName && copy.args == args) {
            copiedEvidence =
                copiedEvidence.copy(
                    connect = current.connect,
                    transportProtocol = current.transportProtocol,
                )
        }
        copy.evidence = copiedEvidence
        jvmStackTraceStorage?.let { copy.jvmStackTraceStorage = it }
        stackFrameDetailsStorage?.let { copy.stackFrameDetailsStorage = it }
        return copy
    }

    protected fun attachResolvedEvidence(
        pathResolution: PathResolution,
        connect: ConnectResolution,
        execArgv: ExecArgvResolution,
        openerExecutable: String?,
    ) {
        evidence =
            evidence.copy(
                pathResolution = pathResolution,
                connect = connect,
                execArgv = execArgv,
                openerExecutable = openerExecutable,
            )
    }

    @Volatile
    private var jvmStackTraceStorage: Array<StackTraceElement>? = null

    /** Optional per-frame JVM descriptor/BCI metadata aligned with [jvmStackTrace]. */
    internal var stackFrameDetails: List<StackFrameDetail>?
        get() = stackFrameDetailsStorage
        set(value) {
            stackFrameDetailsStorage = value?.let { java.util.List.copyOf(it) }
        }

    /** A defensive snapshot; attribution must not mutate an event after publication. */
    var jvmStackTrace: Array<StackTraceElement>?
        get() = jvmStackTraceStorage?.copyOf()
        set(value) {
            jvmStackTraceStorage = value?.copyOf()
        }

    /**
     * A generic event for syscalls that don't have a specialized type yet.
     */
    class Generic(
        override val tid: Tid,
        override val syscallName: String,
        args: List<Long>,
        paths: List<String> = emptyList(),
        stackTrace: List<String>? = null,
    ) : TraceEvent() {
        val args: List<Long> = java.util.List.copyOf(args)
        override val paths: List<String> = java.util.List.copyOf(paths)
        override val stackTrace: List<String>? = stackTrace?.let { java.util.List.copyOf(it) }

        fun copy(
            tid: Tid = this.tid,
            syscallName: String = this.syscallName,
            args: List<Long> = this.args,
            paths: List<String> = this.paths,
            stackTrace: List<String>? = this.stackTrace,
        ): Generic = copyEvidenceTo(Generic(tid, syscallName, args, paths, stackTrace))

        operator fun component1(): Tid = tid

        operator fun component2(): String = syscallName

        operator fun component3(): List<Long> = args

        operator fun component4(): List<String> = paths

        operator fun component5(): List<String>? = stackTrace

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Generic) return false
            // INVARIANT: TID is ignored for behavioral equality (required for deduplication)
            if (syscallName != other.syscallName) return false
            if (args != other.args) return false
            if (paths != other.paths) return false
            if (stackTrace != other.stackTrace) return false
            return pathResolution == other.pathResolution && connectResolution == other.connectResolution
        }

        override fun hashCode(): Int {
            var result = syscallName.hashCode()
            result = 31 * result + args.hashCode()
            result = 31 * result + paths.hashCode()
            result = 31 * result + (stackTrace?.hashCode() ?: 0)
            result = 31 * result + pathResolution.hashCode()
            result = 31 * result + connectResolution.hashCode()
            return result
        }
    }

    /**
     * Specialized event for file opening operations (OPEN, OPENAT, OPENAT2).
     */
    class Open(
        override val tid: Tid,
        override val syscallName: String,
        val path: String,
        val flags: Long,
        val mode: Int,
        stackTrace: List<String>? = null,
        val openFlagsEvidence: OpenFlagsEvidence = defaultOpenFlagsEvidence(syscallName, flags),
    ) : TraceEvent() {
        override val paths: List<String> = listOf(path)
        override val stackTrace: List<String>? = stackTrace?.let { java.util.List.copyOf(it) }

        init {
            require(flags == openFlagsEvidence.value) {
                "Legacy flags must agree with typed openFlagsEvidence"
            }
        }

        val openerExecutable: String? get() = openerExecutableInternal

        fun copy(
            tid: Tid = this.tid,
            syscallName: String = this.syscallName,
            path: String = this.path,
            flags: Long = this.flags,
            mode: Int = this.mode,
            stackTrace: List<String>? = this.stackTrace,
        ): Open {
            val evidence = if (flags != this.flags) {
                OpenFlagsEvidence.Complete(flags)
            } else if (syscallName.equals(this.syscallName, ignoreCase = true)) {
                openFlagsEvidence
            } else {
                defaultOpenFlagsEvidence(syscallName, flags)
            }
            return copyEvidenceTo(Open(tid, syscallName, path, flags, mode, stackTrace, evidence))
        }

        operator fun component1(): Tid = tid

        operator fun component2(): String = syscallName

        operator fun component3(): String = path

        operator fun component4(): Long = flags

        operator fun component5(): Int = mode

        operator fun component6(): List<String>? = stackTrace

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Open) return false
            if (syscallName != other.syscallName) return false
            if (path != other.path) return false
            if (flags != other.flags) return false
            if (mode != other.mode) return false
            if (openFlagsEvidence != other.openFlagsEvidence) return false
            if (openerExecutable != other.openerExecutable) return false
            if (stackTrace != other.stackTrace) return false
            return pathResolution == other.pathResolution
        }

        override fun hashCode(): Int {
            var result = syscallName.hashCode()
            result = 31 * result + path.hashCode()
            result = 31 * result + flags.hashCode()
            result = 31 * result + mode
            result = 31 * result + openFlagsEvidence.hashCode()
            result = 31 * result + (openerExecutable?.hashCode() ?: 0)
            result = 31 * result + (stackTrace?.hashCode() ?: 0)
            result = 31 * result + pathResolution.hashCode()
            return result
        }
    }

    /**
     * Specialized event for process execution (EXECVE, EXECVEAT).
     */
    class Exec(
        override val tid: Tid,
        override val syscallName: String,
        val path: String,
        stackTrace: List<String>? = null,
    ) : TraceEvent() {
        private var argvStorage: List<String>? = null

        constructor(
            tid: Tid,
            syscallName: String,
            path: String,
            argv: List<String>?,
            stackTrace: List<String>?,
        ) : this(tid, syscallName, path, stackTrace) {
            if (argv != null) {
                val snapshot = java.util.List.copyOf(argv)
                argvStorage = snapshot
                attachExecArgvEvidence(ExecArgvResolution.Resolved(snapshot))
            } else {
                attachExecArgvEvidence(legacyExecArgvResolution(syscallName))
            }
        }

        val argv: List<String>?
            get() = argvStorage ?: (execArgvResolution as? ExecArgvResolution.Resolved)?.argv

        override val paths: List<String> = listOf(path)
        override val stackTrace: List<String>? = stackTrace?.let { java.util.List.copyOf(it) }

        fun copy(
            tid: Tid = this.tid,
            syscallName: String = this.syscallName,
            path: String = this.path,
            stackTrace: List<String>? = this.stackTrace,
        ): Exec =
            copyEvidenceTo(Exec(tid, syscallName, path, stackTrace)).also { copied ->
                if (copied.syscallName == this.syscallName && copied.path == this.path) {
                    copied.argvStorage = argvStorage
                    copied.attachExecArgvEvidence(execArgvResolution)
                }
            }

        operator fun component1(): Tid = tid

        operator fun component2(): String = syscallName

        operator fun component3(): String = path

        operator fun component4(): List<String>? = stackTrace

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Exec) return false
            if (syscallName != other.syscallName) return false
            if (path != other.path) return false
            if (execArgvResolution != other.execArgvResolution) return false
            if (stackTrace != other.stackTrace) return false
            return pathResolution == other.pathResolution
        }

        override fun hashCode(): Int {
            var result = syscallName.hashCode()
            result = 31 * result + path.hashCode()
            result = 31 * result + execArgvResolution.hashCode()
            result = 31 * result + (stackTrace?.hashCode() ?: 0)
            result = 31 * result + pathResolution.hashCode()
            return result
        }
    }

    /**
     * Specialized event for memory mapping (MMAP).
     */
    class Mmap(
        override val tid: Tid,
        val addr: Long,
        val len: Long,
        val protection: MmapProtection,
        val mappingFlags: MmapFlags,
        val fileDescriptor: MmapFileDescriptor,
        val offset: Long,
        stackTrace: List<String>? = null,
    ) : TraceEvent() {
        override val syscallName: String = "MMAP"
        override val stackTrace: List<String>? = stackTrace?.let { java.util.List.copyOf(it) }

        fun copy(
            tid: Tid = this.tid,
            addr: Long = this.addr,
            len: Long = this.len,
            protection: MmapProtection = this.protection,
            mappingFlags: MmapFlags = this.mappingFlags,
            fileDescriptor: MmapFileDescriptor = this.fileDescriptor,
            offset: Long = this.offset,
            stackTrace: List<String>? = this.stackTrace,
        ): Mmap = copyEvidenceTo(Mmap(tid, addr, len, protection, mappingFlags, fileDescriptor, offset, stackTrace))

        operator fun component1(): Tid = tid

        operator fun component2(): Long = addr

        operator fun component3(): Long = len

        operator fun component4(): MmapProtection = protection

        operator fun component5(): MmapFlags = mappingFlags

        operator fun component6(): MmapFileDescriptor = fileDescriptor

        operator fun component7(): Long = offset

        operator fun component8(): List<String>? = stackTrace

        /** Returns true if the mapping is executable (PROT_EXEC). */
        val isExecutable: Boolean get() = protection.allowsExecution

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Mmap) return false
            if (addr != other.addr) return false
            if (len != other.len) return false
            if (protection != other.protection) return false
            if (mappingFlags != other.mappingFlags) return false
            if (fileDescriptor != other.fileDescriptor) return false
            if (offset != other.offset) return false
            if (stackTrace != other.stackTrace) return false
            return pathResolution == other.pathResolution
        }

        override fun hashCode(): Int {
            var result = addr.hashCode()
            result = 31 * result + len.hashCode()
            result = 31 * result + protection.hashCode()
            result = 31 * result + mappingFlags.hashCode()
            result = 31 * result + fileDescriptor.hashCode()
            result = 31 * result + offset.hashCode()
            result = 31 * result + (stackTrace?.hashCode() ?: 0)
            result = 31 * result + pathResolution.hashCode()
            return result
        }
    }

    /**
     * Specialized event for network socket operations.
     */
    class Socket(
        override val tid: Tid,
        val domain: Int,
        val type: Int,
        val protocol: Int,
        stackTrace: List<String>? = null,
    ) : TraceEvent() {
        override val syscallName: String = "SOCKET"
        override val stackTrace: List<String>? = stackTrace?.let { java.util.List.copyOf(it) }

        fun copy(
            tid: Tid = this.tid,
            domain: Int = this.domain,
            type: Int = this.type,
            protocol: Int = this.protocol,
            stackTrace: List<String>? = this.stackTrace,
        ): Socket = copyEvidenceTo(Socket(tid, domain, type, protocol, stackTrace))

        operator fun component1(): Tid = tid

        operator fun component2(): Int = domain

        operator fun component3(): Int = type

        operator fun component4(): Int = protocol

        operator fun component5(): List<String>? = stackTrace

        val addressFamily: AddressFamily get() = AddressFamily.fromRaw(domain)
        val socketType: SocketType get() = SocketType(type)
        val ipProtocol: IpProtocol get() = IpProtocol(protocol)

        /** Returns true if this is an AF_INET or AF_INET6 socket. */
        val isIpSocket: Boolean get() = domain == AddressFamily.INET_RAW || domain == AddressFamily.INET6_RAW

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Socket) return false
            if (domain != other.domain) return false
            if (type != other.type) return false
            if (protocol != other.protocol) return false
            if (stackTrace != other.stackTrace) return false
            return pathResolution == other.pathResolution
        }

        override fun hashCode(): Int {
            var result = domain
            result = 31 * result + type
            result = 31 * result + protocol
            result = 31 * result + (stackTrace?.hashCode() ?: 0)
            result = 31 * result + pathResolution.hashCode()
            return result
        }
    }

    /**
     * Specialized event for filesystem mutation (MKDIR, RMDIR, UNLINK, etc.).
     */
    class FsMutation(
        override val tid: Tid,
        override val syscallName: String,
        paths: List<String>,
        stackTrace: List<String>? = null,
    ) : TraceEvent() {
        override val paths: List<String> = java.util.List.copyOf(paths)
        override val stackTrace: List<String>? = stackTrace?.let { java.util.List.copyOf(it) }

        fun copy(
            tid: Tid = this.tid,
            syscallName: String = this.syscallName,
            paths: List<String> = this.paths,
            stackTrace: List<String>? = this.stackTrace,
        ): FsMutation = copyEvidenceTo(FsMutation(tid, syscallName, paths, stackTrace))

        operator fun component1(): Tid = tid

        operator fun component2(): String = syscallName

        operator fun component3(): List<String> = paths

        operator fun component4(): List<String>? = stackTrace

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is FsMutation) return false
            if (syscallName != other.syscallName) return false
            if (paths != other.paths) return false
            if (stackTrace != other.stackTrace) return false
            return pathResolution == other.pathResolution
        }

        override fun hashCode(): Int {
            var result = syscallName.hashCode()
            result = 31 * result + paths.hashCode()
            result = 31 * result + (stackTrace?.hashCode() ?: 0)
            result = 31 * result + pathResolution.hashCode()
            return result
        }
    }

    internal fun attachConnectEvidence(evidence: ConnectResolution) {
        this.evidence = this.evidence.copy(connect = evidence)
    }

    internal fun attachExecArgvEvidence(evidence: ExecArgvResolution) {
        this.evidence = this.evidence.copy(execArgv = evidence)
    }

    companion object {
        @JvmStatic
        fun fromSyscallEvent(event: SyscallEvent<SyscallEventState.Resolved>): TraceEvent {
            val openHowFlags = event.openHowFlags
            val base =
                if (event.syscallName.equals("OPENAT2", ignoreCase = true) && event.paths.isNotEmpty() && openHowFlags != null) {
                    Open(
                        tid = event.tid,
                        syscallName = event.syscallName,
                        path = event.paths[0],
                        flags = openHowFlags,
                        mode = 0,
                        stackTrace = event.stackTrace,
                        openFlagsEvidence = OpenFlagsEvidence.Complete(openHowFlags),
                    )
                } else {
                    invoke(event.tid.value, event.syscallName, event.args.toLongArray(), event.paths, event.stackTrace)
                }
            return base.also {
                it.attachResolvedEvidence(
                    pathResolution = event.pathResolution,
                    connect = event.connectResolution,
                    execArgv = event.execArgvResolution,
                    openerExecutable = event.openerExecutable,
                )
            }
        }

        private const val INDEX_ADDR = 0
        private const val INDEX_LEN = 1
        private const val INDEX_PROT = 2
        private const val INDEX_FLAGS = 3
        private const val INDEX_FD = 4
        private const val INDEX_OFFSET = 5

        private const val INDEX_DOMAIN = 0
        private const val INDEX_TYPE = 1
        private const val INDEX_PROTOCOL = 2

        private const val INDEX_OPEN_FLAGS = 1
        private const val INDEX_OPENAT_FLAGS = 2

        private const val MIN_MMAP_ARGS = 6
        private const val MIN_SOCKET_ARGS = 3

        /**
         * Legacy factory method for creating a [TraceEvent].
         * Maps raw data into the polymorphic hierarchy.
         */
        operator fun invoke(
            tidValue: Int,
            syscallName: String,
            args: LongArray,
            paths: List<String> = emptyList(),
            stackTrace: List<String>? = null,
        ): TraceEvent {
            val tid = Tid(tidValue)
            return when (syscallName.uppercase(java.util.Locale.ROOT)) {
                "OPEN", "OPENAT", "OPENAT2" -> createOpenEvent(tid, syscallName, args, paths, stackTrace)
                "EXECVE", "EXECVEAT" -> createExecEvent(tid, syscallName, args, paths, stackTrace)
                "MMAP" -> createMmapEvent(tid, args, stackTrace)
                "SOCKET" -> createSocketEvent(tid, args, stackTrace)
                in ProfilerSyscallCatalog.FILE_SYSTEM_MUTATIONS ->
                    createFsMutationEvent(tid, syscallName, args, paths, stackTrace)

                else -> Generic(tid, syscallName, args.toList(), paths, stackTrace)
            }
        }

        private fun createOpenEvent(
            tid: Tid,
            syscallName: String,
            args: LongArray,
            paths: List<String>,
            stackTrace: List<String>?,
        ): TraceEvent {
            return if (paths.isNotEmpty()) {
                val (flags, evidence) = when (syscallName) {
                    "OPEN" -> args.getOrNull(INDEX_OPEN_FLAGS)?.let { it to OpenFlagsEvidence.Complete(it) }
                        ?: 0L to OpenFlagsEvidence.Incomplete(0L, setOf("flags"))
                    "OPENAT" -> args.getOrNull(INDEX_OPENAT_FLAGS)?.let { it to OpenFlagsEvidence.Complete(it) }
                        ?: 0L to OpenFlagsEvidence.Incomplete(0L, setOf("flags"))
                    "OPENAT2" -> 0L to OpenFlagsEvidence.Incomplete(0L, setOf("open_how.flags"))
                    else -> 0L to OpenFlagsEvidence.Incomplete(0L, setOf("flags"))
                }
                Open(tid, syscallName, paths[0], flags, 0, stackTrace, evidence)
            } else {
                Generic(tid, syscallName, args.toList(), paths, stackTrace)
            }
        }

        private fun createExecEvent(
            tid: Tid,
            syscallName: String,
            args: LongArray,
            paths: List<String>,
            stackTrace: List<String>?,
        ): TraceEvent {
            return if (paths.isNotEmpty()) {
                Exec(tid, syscallName, paths[0], stackTrace)
            } else {
                Generic(tid, syscallName, args.toList(), paths, stackTrace)
            }
        }

        private fun createMmapEvent(
            tid: Tid,
            args: LongArray,
            stackTrace: List<String>?,
        ): TraceEvent {
            return if (args.size >= MIN_MMAP_ARGS) {
                Mmap(
                    tid,
                    args[INDEX_ADDR],
                    args[INDEX_LEN],
                    MmapProtection(args[INDEX_PROT].toInt()),
                    MmapFlags(args[INDEX_FLAGS].toInt()),
                    MmapFileDescriptor(args[INDEX_FD].toInt()),
                    args[INDEX_OFFSET],
                    stackTrace,
                )
            } else {
                Generic(tid, "MMAP", args.toList(), emptyList(), stackTrace)
            }
        }

        private fun createSocketEvent(
            tid: Tid,
            args: LongArray,
            stackTrace: List<String>?,
        ): TraceEvent {
            return if (args.size >= MIN_SOCKET_ARGS) {
                Socket(tid, args[INDEX_DOMAIN].toInt(), args[INDEX_TYPE].toInt(), args[INDEX_PROTOCOL].toInt(), stackTrace)
            } else {
                Generic(tid, "SOCKET", args.toList(), emptyList(), stackTrace)
            }
        }

        private fun createFsMutationEvent(
            tid: Tid,
            syscallName: String,
            args: LongArray,
            paths: List<String>,
            stackTrace: List<String>?,
        ): TraceEvent {
            return if (paths.isNotEmpty()) {
                FsMutation(tid, syscallName, paths, stackTrace)
            } else {
                Generic(tid, syscallName, args.toList(), paths, stackTrace)
            }
        }
    }
}
