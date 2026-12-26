package io.mazewall.profiler.api

import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.compiler.ClassifiedEndpoint
import io.mazewall.profiler.compiler.EndpointClassifier
import io.mazewall.profiler.compiler.ObservedBindKind
import io.mazewall.profiler.compiler.ObservedTransportProtocol

/** Which collector produced an observation. Strategies are not interchangeable. */
internal enum class ObservationSource {
    USER_NOTIF,
    STRACE,
    EBPF,
}

/** Correlation key for merging collectors (eBPF + USER_NOTIF) later. */
internal data class ObservationCorrelation(
    val tgid: Int,
    val tid: Tid,
    val ktimeNs: Long? = null,
)

/** Result of decoding the exact flags operand reported by a tracing backend. */
internal sealed interface OpenFlagsEvidence {
    val value: Long

    data class Complete(
        override val value: Long,
    ) : OpenFlagsEvidence

    class Incomplete(
        override val value: Long,
        unknownSymbols: Set<String>,
    ) : OpenFlagsEvidence {
        val unknownSymbols: Set<String> = java.util.Set.copyOf(unknownSymbols)

        init {
            require(unknownSymbols.isNotEmpty()) { "incomplete open flags need an unknown symbol" }
        }

        override fun equals(other: Any?): Boolean = other is Incomplete && value == other.value && unknownSymbols == other.unknownSymbols

        override fun hashCode(): Int = 31 * value.hashCode() + unknownSymbols.hashCode()

        override fun toString(): String = "Incomplete(value=$value, unknownSymbols=$unknownSymbols)"
    }
}

/**
 * Operator-facing syscall evidence for a Bill of Behavior, distinct from raw eBPF ringbuf records.
 * [TraceEvent] remains the USER_NOTIF wire shape; collectors translate into this type
 * before [io.mazewall.profiler.compiler.BobCompiler].
 *
 * The original data-class constructors and generated copies retain caller-supplied lists.
 * Event factories and [ProfilingResult] publish immutable snapshots. Generated copies preserve
 * typed evidence while retaining the paths projection and its syscall name or io_uring opcode;
 * explicitly replacing paths with an ordinary list uses the legacy resolution adapter.
 */
internal sealed interface ProfileObservation {
    val correlation: ObservationCorrelation
    val source: ObservationSource
    val paths: List<String>
    val pathResolution: PathResolution

    class Syscall(
        override val correlation: ObservationCorrelation,
        override val source: ObservationSource,
        val name: String,
        args: List<Long> = emptyList(),
        paths: List<String> = emptyList(),
        openFlags: Long? = null,
        /** Tier E semantic context; null for unattributed observations. */
        val contextId: Long? = null,
        val openFlagsEvidence: OpenFlagsEvidence? = openFlags?.let(OpenFlagsEvidence::Complete),
    ) : ProfileObservation {
        val args: List<Long> = java.util.List.copyOf(args)

        /**
         * Legacy numeric projection. It is available only when [openFlagsEvidence] is complete;
         * callers that need to reason about unresolved flags must use the typed evidence.
         */
        val openFlags: Long? = (openFlagsEvidence as? OpenFlagsEvidence.Complete)?.value ?: openFlags?.takeIf { openFlagsEvidence == null }
        override val pathResolution: PathResolution = paths.resolutionFor("syscall:$name") ?: legacyPathResolution(name, paths)
        internal val execArgvResolution: ExecArgvResolution =
            (paths as? ObservationPaths)?.takeIf { it.operation == "syscall:$name" }?.execArgv ?: legacyExecArgvResolution(name)
        internal val openerExecutable: String? =
            (paths as? ObservationPaths)?.takeIf { it.operation == "syscall:$name" }?.openerExecutable
        internal val bindKind: ObservedBindKind? =
            (paths as? ObservationPaths)?.takeIf { it.operation == "syscall:$name" }?.bindKind
        override val paths: List<String> = java.util.List.copyOf(pathResolution.paths)

        init {
            require(openFlags == null || openFlagsEvidence == null || openFlags == openFlagsEvidence.value) {
                "Legacy openFlags must agree with typed openFlagsEvidence"
            }
        }

        internal fun withPathResolution(resolution: PathResolution): Syscall =
            Syscall(
                correlation,
                source,
                name,
                args,
                ObservationPaths("syscall:$name", resolution, execArgvResolution, openerExecutable, bindKind = bindKind),
                openFlags,
                contextId,
                openFlagsEvidence,
            )

        internal fun withProcessContext(
            execArgv: ExecArgvResolution,
            openerExecutable: String?,
        ): Syscall =
            Syscall(
                correlation,
                source,
                name,
                args,
                ObservationPaths("syscall:$name", pathResolution, execArgv, openerExecutable, bindKind = bindKind),
                openFlags,
                contextId,
                openFlagsEvidence,
            )

        internal fun withBindKind(kind: ObservedBindKind?): Syscall =
            Syscall(
                correlation,
                source,
                name,
                args,
                ObservationPaths("syscall:$name", pathResolution, execArgvResolution, openerExecutable, bindKind = kind),
                openFlags,
                contextId,
                openFlagsEvidence,
            )

        fun copy(
            correlation: ObservationCorrelation = this.correlation,
            source: ObservationSource = this.source,
            name: String = this.name,
            args: List<Long> = this.args,
            paths: List<String> = this.paths,
            openFlags: Long? = this.openFlags,
            contextId: Long? = this.contextId,
            openFlagsEvidence: OpenFlagsEvidence? = if (openFlags == this.openFlags) this.openFlagsEvidence else openFlags?.let(OpenFlagsEvidence::Complete),
        ): Syscall {
            val effectiveOpenFlags =
                if (openFlags == this.openFlags && openFlagsEvidence != this.openFlagsEvidence) {
                    (openFlagsEvidence as? OpenFlagsEvidence.Complete)?.value
                } else {
                    openFlags
                }
            val copied = Syscall(correlation, source, name, args, paths, effectiveOpenFlags, contextId, openFlagsEvidence)
            return if (name == this.name && paths === this.paths) {
                copied.withPathResolution(pathResolution).withProcessContext(execArgvResolution, openerExecutable).withBindKind(bindKind)
            } else {
                copied
            }
        }

        operator fun component1(): ObservationCorrelation = correlation

        operator fun component2(): ObservationSource = source

        operator fun component3(): String = name

        operator fun component4(): List<Long> = args

        operator fun component5(): List<String> = paths

        operator fun component6(): Long? = openFlags

        operator fun component7(): Long? = contextId

        override fun equals(other: Any?): Boolean =
            other is Syscall &&
                correlation == other.correlation &&
                source == other.source &&
                name == other.name &&
                args == other.args &&
                pathResolution == other.pathResolution &&
                execArgvResolution == other.execArgvResolution &&
                openerExecutable == other.openerExecutable &&
                bindKind == other.bindKind &&
                openFlags == other.openFlags &&
                contextId == other.contextId &&
                openFlagsEvidence == other.openFlagsEvidence

        override fun hashCode(): Int {
            var result = correlation.hashCode()
            result = 31 * result + source.hashCode()
            result = 31 * result + name.hashCode()
            result = 31 * result + args.hashCode()
            result = 31 * result + pathResolution.hashCode()
            result = 31 * result + execArgvResolution.hashCode()
            result = 31 * result + (openerExecutable?.hashCode() ?: 0)
            result = 31 * result + (bindKind?.hashCode() ?: 0)
            result = 31 * result + (openFlags?.hashCode() ?: 0)
            result = 31 * result + (contextId?.hashCode() ?: 0)
            result = 31 * result + (openFlagsEvidence?.hashCode() ?: 0)
            return result
        }

        override fun toString(): String =
            "Syscall(correlation=$correlation, source=$source, name=$name, args=$args, paths=$paths, openFlags=${openFlags ?: "none"}, contextId=${contextId ?: "none"}, openFlagsEvidence=${openFlagsEvidence ?: "none"}, pathResolution=$pathResolution)"
    }

    class IoUring(
        override val correlation: ObservationCorrelation,
        override val source: ObservationSource,
        val opcode: String,
        paths: List<String> = emptyList(),
    ) : ProfileObservation {
        override val pathResolution: PathResolution = paths.resolutionFor("uring:$opcode") ?: legacyPathResolution(opcode, paths, if (UringOp.parse(opcode).isPathBearing()) 1 else 0)
        override val paths: List<String> = java.util.List.copyOf(pathResolution.paths)

        internal fun withPathResolution(resolution: PathResolution): IoUring = IoUring(correlation, source, opcode, ObservationPaths("uring:$opcode", resolution))

        fun copy(
            correlation: ObservationCorrelation = this.correlation,
            source: ObservationSource = this.source,
            opcode: String = this.opcode,
            paths: List<String> = this.paths,
        ): IoUring {
            val copied = IoUring(correlation, source, opcode, paths)
            return if (opcode == this.opcode && paths === this.paths) copied.withPathResolution(pathResolution) else copied
        }

        operator fun component1(): ObservationCorrelation = correlation

        operator fun component2(): ObservationSource = source

        operator fun component3(): String = opcode

        operator fun component4(): List<String> = paths

        override fun equals(other: Any?): Boolean = other is IoUring && correlation == other.correlation && source == other.source && opcode == other.opcode && pathResolution == other.pathResolution

        override fun hashCode(): Int {
            var result = correlation.hashCode()
            result = 31 * result + source.hashCode()
            result = 31 * result + opcode.hashCode()
            result = 31 * result + pathResolution.hashCode()
            return result
        }

        override fun toString(): String = "IoUring(correlation=$correlation, source=$source, opcode=$opcode, paths=$paths, pathResolution=$pathResolution)"
    }

    class Connect(
        override val correlation: ObservationCorrelation,
        override val source: ObservationSource,
        val endpoint: NetworkEndpoint,
        paths: List<String> = emptyList(),
    ) : ProfileObservation {
        override val pathResolution: PathResolution = paths.resolutionFor("connect") ?: legacyPathResolution("CONNECT", paths, 0)
        internal val transportProtocol: ObservedTransportProtocol? =
            (paths as? ObservationPaths)?.takeIf { it.operation == "connect" }?.transportProtocol
        override val paths: List<String> = java.util.List.copyOf(pathResolution.paths)

        internal fun withPathResolution(resolution: PathResolution): Connect = Connect(correlation, source, endpoint, ObservationPaths("connect", resolution, transportProtocol = transportProtocol))

        internal fun withTransportProtocol(protocol: ObservedTransportProtocol?): Connect =
            Connect(correlation, source, endpoint, ObservationPaths("connect", pathResolution, transportProtocol = protocol))

        fun copy(
            correlation: ObservationCorrelation = this.correlation,
            source: ObservationSource = this.source,
            endpoint: NetworkEndpoint = this.endpoint,
            paths: List<String> = this.paths,
        ): Connect {
            val copied = Connect(correlation, source, endpoint, paths)
            return if (paths === this.paths) copied.withPathResolution(pathResolution).withTransportProtocol(transportProtocol) else copied
        }

        operator fun component1(): ObservationCorrelation = correlation

        operator fun component2(): ObservationSource = source

        operator fun component3(): NetworkEndpoint = endpoint

        operator fun component4(): List<String> = paths

        override fun equals(other: Any?): Boolean =
            other is Connect &&
                correlation == other.correlation &&
                source == other.source &&
                endpoint == other.endpoint &&
                transportProtocol == other.transportProtocol &&
                pathResolution == other.pathResolution

        override fun hashCode(): Int {
            var result = correlation.hashCode()
            result = 31 * result + source.hashCode()
            result = 31 * result + endpoint.hashCode()
            result = 31 * result + (transportProtocol?.hashCode() ?: 0)
            result = 31 * result + pathResolution.hashCode()
            return result
        }

        override fun toString(): String = "Connect(correlation=$correlation, source=$source, endpoint=$endpoint, paths=$paths, pathResolution=$pathResolution)"
    }

    companion object {
        @JvmStatic
        @JvmOverloads
        fun fromSyscallEvent(
            event: SyscallEvent<SyscallEventState.Resolved>,
            source: ObservationSource = ObservationSource.USER_NOTIF,
            tgid: Int = 0,
        ): ProfileObservation = fromTraceEvent(TraceEvent.fromSyscallEvent(event), source, tgid)

        @JvmStatic
        @JvmOverloads
        fun fromTraceEvent(
            event: TraceEvent,
            source: ObservationSource = ObservationSource.USER_NOTIF,
            tgid: Int = 0,
        ): ProfileObservation {
            val corr = ObservationCorrelation(tgid = tgid, tid = event.tid)
            val name = event.syscallName.uppercase(java.util.Locale.ROOT)
            val observation = when (event) {
                is TraceEvent.Open ->
                    Syscall(corr, source, name, emptyList(), event.paths, event.flags, openFlagsEvidence = event.openFlagsEvidence)
                is TraceEvent.Exec ->
                    Syscall(corr, source, name, emptyList(), event.paths)
                is TraceEvent.FsMutation ->
                    Syscall(corr, source, name, emptyList(), event.paths)
                is TraceEvent.Socket ->
                    Syscall(corr, source, "SOCKET", listOf(event.domain.toLong(), event.type.toLong(), event.protocol.toLong()))
                is TraceEvent.Mmap ->
                    Syscall(corr, source, "MMAP", emptyList())
                is TraceEvent.Generic -> genericToObservation(corr, source, name, event)
            }
            return when (observation) {
                is Syscall ->
                    observation
                        .withPathResolution(event.pathResolution)
                        .withProcessContext(event.execArgvResolution, event.openerExecutableInternal)
                is Connect -> observation.withPathResolution(event.pathResolution)
                is IoUring -> observation.withPathResolution(event.pathResolution)
            }
        }

        private fun genericToObservation(
            corr: ObservationCorrelation,
            source: ObservationSource,
            name: String,
            event: TraceEvent.Generic,
        ): ProfileObservation =
            when (val connection = event.connectResolution) {
                is ConnectResolution.Resolved ->
                    when {
                        name.equals("CONNECT", ignoreCase = true) ->
                            Connect(corr, source, connection.endpoint).withTransportProtocol(event.transportProtocol)
                        name.equals("BIND", ignoreCase = true) ->
                            Syscall(corr, source, name, event.args, event.paths, openFlagsFrom(name, event.args))
                                .withBindKind(classifyBindEndpoint(connection.endpoint, event.transportProtocol))
                        else ->
                            Syscall(corr, source, name, event.args, event.paths, openFlagsFrom(name, event.args))
                    }
                is ConnectResolution.Failed -> {
                    val base = Syscall(corr, source, name, event.args, event.paths, openFlagsFrom(name, event.args))
                    if (name.equals("BIND", ignoreCase = true)) base.withBindKind(ObservedBindKind.UNRESOLVED) else base
                }
                ConnectResolution.NotApplicable ->
                    Syscall(corr, source, name, event.args, event.paths, openFlagsFrom(name, event.args))
            }

        private fun classifyBindEndpoint(
            endpoint: NetworkEndpoint,
            protocol: ObservedTransportProtocol?,
        ): ObservedBindKind =
            when (EndpointClassifier.classify(endpoint)) {
                is ClassifiedEndpoint.Netlink -> ObservedBindKind.NETLINK
                is ClassifiedEndpoint.UnixPath, is ClassifiedEndpoint.UnixAbstract -> ObservedBindKind.UNIX
                is ClassifiedEndpoint.Inet ->
                    when (protocol) {
                        ObservedTransportProtocol.TCP -> ObservedBindKind.INET_TCP
                        ObservedTransportProtocol.UDP -> ObservedBindKind.INET_UDP
                        ObservedTransportProtocol.SCTP, null -> ObservedBindKind.INET_OTHER
                    }
            }

        private fun openFlagsFrom(
            name: String,
            args: List<Long>,
        ): Long? {
            return when (name) {
                "OPEN" -> args.getOrNull(1)
                "OPENAT" -> args.getOrNull(2)
                else -> null
            }
        }
    }
}

/**
 * An immutable evidence record carried by the original data-class paths component.
 * Generated copies retain it unless callers replace paths or change the operation.
 * List equality stays structural; observation equality explicitly includes the resolution.
 */
private class ObservationPaths(
    val operation: String,
    val resolution: PathResolution,
    val execArgv: ExecArgvResolution = ExecArgvResolution.NotApplicable,
    val openerExecutable: String? = null,
    val transportProtocol: ObservedTransportProtocol? = null,
    val bindKind: ObservedBindKind? = null,
) : List<String> by java.util.List.copyOf(resolution.paths)

private fun List<String>.resolutionFor(operation: String): PathResolution? = (this as? ObservationPaths)?.takeIf { it.operation == operation }?.resolution
