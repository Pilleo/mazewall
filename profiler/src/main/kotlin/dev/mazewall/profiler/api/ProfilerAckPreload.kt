package dev.mazewall.profiler.api

import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.daemon.SeccompStreamEnd
import dev.mazewall.platform.socket.ConnectResolution
import dev.mazewall.profiler.compiler.BobCompiler
import dev.mazewall.profiler.compiler.ClassifiedEndpoint
import dev.mazewall.profiler.compiler.EndpointClassifier
import dev.mazewall.profiler.compiler.ExplicitTransportProtocol
import dev.mazewall.profiler.compiler.LinuxOpenFlags
import dev.mazewall.profiler.compiler.OpenAccessMode
import dev.mazewall.profiler.internal.ConnectResolutionWire
import dev.mazewall.profiler.internal.OpenHowWire
import dev.mazewall.profiler.internal.PathResolutionWire
import dev.mazewall.profiler.internal.ProcessContextWire
import dev.mazewall.profiler.internal.ProfilerTraceListener
import dev.mazewall.profiler.internal.TraceEventDecodeResult
import dev.mazewall.profiler.internal.TraceEventDecoder
import dev.mazewall.profiler.internal.TraceEventQueue
import dev.mazewall.profiler.internal.TraceListenerEvent
import dev.mazewall.profiler.internal.TraceListenerState
import dev.mazewall.profiler.internal.TraceStreamEndWire
import dev.mazewall.profiler.internal.shouldDeduplicateTraceEvent
import java.util.logging.Logger

/**
 * Initializes ACK/result types before USER_NOTIF is installed.
 * Dummy file I/O is not used: that does not load these classes and swallows failures.
 */
internal object ProfilerAckPreload {
    private const val WARMUP_PORT = 53

    @Volatile
    internal var hostExecutablePath: String? = null
        private set

    internal val requiredBinaryNames: List<String> =
        listOf(
            ProfilingResult::class.java.name,
            BillOfBehavior::class.java.name,
            BobCompiler::class.java.name,
            TraceEvent::class.java.name,
            TraceEvent.Generic::class.java.name,
            TraceEvent.Open::class.java.name,
            TraceEvent.Exec::class.java.name,
            TraceEvent.Mmap::class.java.name,
            TraceEvent.Socket::class.java.name,
            TraceEvent.FsMutation::class.java.name,
            ProfilerTraceListener::class.java.name,
            dev.mazewall.profiler.internal.TraceAttributionHelpers::class.java.name,
            dev.mazewall.profiler.internal.engine.SubprocessSocketInspector::class.java.name,
            "dev.mazewall.profiler.internal.engine.SubprocessSocketInspectorKt",
            dev.mazewall.profiler.internal.engine.SocketKind::class.java.name,
            dev.mazewall.profiler.internal.engine.SocketKind.Tcp::class.java.name,
            dev.mazewall.profiler.internal.engine.SocketKind.Udp::class.java.name,
            dev.mazewall.profiler.internal.engine.SocketKind.Sctp::class.java.name,
            dev.mazewall.profiler.internal.engine.SocketKind.Raw::class.java.name,
            dev.mazewall.profiler.internal.engine.SocketKind.LocalOrNetlink::class.java.name,
            dev.mazewall.profiler.internal.engine.SocketKind.Unknown::class.java.name,
            dev.mazewall.ffi.DecodedSocketType::class.java.name,
            dev.mazewall.ffi.SocketSemantics::class.java.name,
            dev.mazewall.ffi.SocketSemantics.Stream::class.java.name,
            dev.mazewall.ffi.SocketSemantics.Datagram::class.java.name,
            dev.mazewall.ffi.SocketSemantics.Raw::class.java.name,
            dev.mazewall.ffi.SocketSemantics.Seqpacket::class.java.name,
            dev.mazewall.ffi.SocketSemantics.Unknown::class.java.name,
            dev.mazewall.profiler.internal.SocketCloseState::class.java.name,
            dev.mazewall.profiler.internal.SocketCloseState.Open::class.java.name,
            dev.mazewall.profiler.internal.SocketCloseState.Closed::class.java.name,
            dev.mazewall.profiler.internal.SocketCloseState.FailedRetryable::class.java.name,
            dev.mazewall.profiler.internal.ArenaCloseState::class.java.name,
            dev.mazewall.profiler.internal.ArenaCloseState.Open::class.java.name,
            dev.mazewall.profiler.internal.ArenaCloseState.Closing::class.java.name,
            dev.mazewall.profiler.internal.ArenaCloseState.Closed::class.java.name,
            dev.mazewall.profiler.internal.BoundedSessionEvidence::class.java.name,
            dev.mazewall.profiler.internal.ProfilerRetentionLimits::class.java.name,
            TraceListenerState::class.java.name,
            TraceListenerState.AwaitingEvent::class.java.name,
            TraceListenerState.ReadingHeader::class.java.name,
            TraceListenerState.ReadingSyscall::class.java.name,
            TraceListenerState.ReadingArguments::class.java.name,
            TraceListenerState.ProcessingEvent::class.java.name,
            TraceListenerState.Disconnected::class.java.name,
            TraceListenerState.HandshakeRejected::class.java.name,
            TraceListenerState.Drained::class.java.name,
            TraceListenerState.ProtocolViolation::class.java.name,
            TraceListenerEvent::class.java.name,
            TraceListenerEvent.HandshakeReceived::class.java.name,
            TraceListenerEvent.HandshakeRejected::class.java.name,
            TraceListenerEvent.AwaitEvent::class.java.name,
            TraceListenerEvent.HeaderRead::class.java.name,
            TraceListenerEvent.SyscallRead::class.java.name,
            TraceListenerEvent.ArgumentsRead::class.java.name,
            TraceListenerEvent.EventRead::class.java.name,
            TraceListenerEvent.SocketClosed::class.java.name,
            TraceListenerEvent.DrainConfirmed::class.java.name,
            TraceListenerEvent.ProtocolRejected::class.java.name,
            TraceEventDecoder::class.java.name,
            TraceEventDecodeResult::class.java.name,
            TraceEventDecodeResult.Event::class.java.name,
            TraceEventDecodeResult.ProtocolViolation::class.java.name,
            PathResolutionWire::class.java.name,
            ConnectResolutionWire::class.java.name,
            ProcessContextWire::class.java.name,
            OpenHowWire::class.java.name,
            TraceStreamEndWire::class.java.name,
            SeccompStreamEnd::class.java.name,
            ResourceRetirement::class.java.name,
            ResourceRetirement.Companion::class.java.name,
            CleanupFailures::class.java.name,
            SyscallEvent::class.java.name,
            PathResolution::class.java.name,
            PathResolution.NotApplicable::class.java.name,
            PathResolution.Resolved::class.java.name,
            PathResolution.Partial::class.java.name,
            PathResolution.Failed::class.java.name,
            PathResolutionFailure::class.java.name,
            PathResolutionCause::class.java.name,
            PathResolutionFailure.Reason::class.java.name,
            PathResolutionFailure.Reason.VmReadDenied::class.java.name,
            PathResolutionFailure.Reason.Missing::class.java.name,
            PathResolutionFailure.Reason.DirFdUnresolved::class.java.name,
            PathResolutionFailure.Reason.Truncated::class.java.name,
            ConnectResolution::class.java.name,
            ConnectResolution.NotApplicable::class.java.name,
            ConnectResolution.Resolved::class.java.name,
            ConnectResolution.Failed::class.java.name,
            ConnectResolution.Reason::class.java.name,
            ExecArgvResolution::class.java.name,
            ExecArgvResolution.NotApplicable::class.java.name,
            ExecArgvResolution.Resolved::class.java.name,
            ExecArgvResolution.Failed::class.java.name,
            ExecArgvResolution.Reason::class.java.name,
            "dev.mazewall.profiler.api.ExecArgvResolutionKt",
            dev.mazewall.profiler.compiler.SbobObservationEvidence::class.java.name,
            dev.mazewall.profiler.compiler.ObservedOpenDetail::class.java.name,
            dev.mazewall.profiler.compiler.ObservedExecDetail::class.java.name,
            dev.mazewall.profiler.compiler.ObservedTransportProtocol::class.java.name,
            dev.mazewall.profiler.compiler.ObservedBindKind::class.java.name,
            LinuxOpenFlags::class.java.name,
            LinuxOpenFlags.ArchFlagBits::class.java.name,
            dev.mazewall.ffi.NativeConstants::class.java.name,
            dev.mazewall.ffi.ArchOpenFlags::class.java.name,
            dev.mazewall.ffi.DecodedOpenFlags::class.java.name,
            dev.mazewall.ffi.OpenAccessMode::class.java.name,
            dev.mazewall.ffi.OpenFlagBit::class.java.name,
            dev.mazewall.ffi.SocketFamily::class.java.name,
            dev.mazewall.ffi.SocketFamily.Unspec::class.java.name,
            dev.mazewall.ffi.SocketFamily.Unix::class.java.name,
            dev.mazewall.ffi.SocketFamily.Inet::class.java.name,
            dev.mazewall.ffi.SocketFamily.Inet6::class.java.name,
            dev.mazewall.ffi.SocketFamily.Netlink::class.java.name,
            dev.mazewall.ffi.SocketFamily.Unknown::class.java.name,
            OpenAccessMode::class.java.name,
            EndpointClassifier::class.java.name,
            ExplicitTransportProtocol::class.java.name,
            ClassifiedEndpoint::class.java.name,
            ClassifiedEndpoint.UnixPath::class.java.name,
            ClassifiedEndpoint.UnixAbstract::class.java.name,
            ClassifiedEndpoint.Netlink::class.java.name,
            ClassifiedEndpoint.Inet::class.java.name,
            NetworkEndpoint::class.java.name,
            OpenFlagsEvidence::class.java.name,
            OpenFlagsEvidence.Complete::class.java.name,
            OpenFlagsEvidence.Incomplete::class.java.name,
            AddressFamily::class.java.name,
            AddressFamily.Known::class.java.name,
            AddressFamily.Unknown::class.java.name,
            SocketType::class.java.name,
            IpProtocol::class.java.name,
            MmapProtection::class.java.name,
            MmapFlags::class.java.name,
            MmapFileDescriptor::class.java.name,
            "dev.mazewall.profiler.api.SyscallPaths",
            "dev.mazewall.profiler.api.SyscallEventKt",
            "dev.mazewall.profiler.api.PathResolutionKt",
            "dev.mazewall.profiler.internal.ConnectResolutionWireKt",
            "dev.mazewall.profiler.api.ProfilerSessionKt",
            "dev.mazewall.profiler.api.TraceEventKt",
            "dev.mazewall.profiler.internal.TraceEventDecoderKt",
            "dev.mazewall.profiler.internal.TraceEventDeduplicatorKt",
            "dev.mazewall.profiler.internal.DecodedTraceEvent",
            dev.mazewall.profiler.internal.CollectionOutcome::class.java.name,
            dev.mazewall.profiler.internal.ListenerRuntimeState::class.java.name,
            dev.mazewall.profiler.internal.DrainLifecycle::class.java.name,
            dev.mazewall.profiler.internal.ProfilerSyscallCatalog::class.java.name,
            dev.mazewall.profiler.internal.BenchmarkRawSyscallDiagnostics::class.java.name,
            dev.mazewall.profiler.internal.BenchmarkRawSyscallDiagnostics.Capture::class.java.name,
            dev.mazewall.profiler.internal.BenchmarkRawSyscallDiagnostics.Record::class.java.name,
            dev.mazewall.profiler.internal.TraceListenerProtocolException::class.java.name,
            dev.mazewall.profiler.internal.TraceCommandWriteResult.Written::class.java.name,
            dev.mazewall.profiler.internal.TraceCommandWriteResult::class.java.name,
            dev.mazewall.profiler.internal.TraceCommandWriteResult.Companion::class.java.name,
            dev.mazewall.profiler.internal.TraceCommandWriteResult.NativeFailure::class.java.name,
            dev.mazewall.profiler.internal.TraceCommandWriteResult.ShortWrite::class.java.name,
            dev.mazewall.profiler.internal.TraceCommandWriteResult.Threw::class.java.name,
            "dev.mazewall.profiler.internal.ProfilerTraceListenerStateKt",
            dev.mazewall.profiler.internal.ListenerStartupCoordinator::class.java.name,
            dev.mazewall.profiler.internal.ThreadDrainOutcome::class.java.name,
            dev.mazewall.profiler.internal.DrainAcquisition::class.java.name,
            dev.mazewall.profiler.internal.DrainAcquisition.Unstarted::class.java.name,
            dev.mazewall.profiler.internal.DrainAcquisition.Await::class.java.name,
            dev.mazewall.profiler.internal.DrainAcquisition.Owned::class.java.name,
        )

    // SUPPRESSION-RATIONALE: [observer-boundary] /proc/self/exe may be unavailable in restricted sandboxes or non-Linux unit tests.
    @Suppress("TooGenericExceptionCaught")
    fun ensureLoaded() {
        if (hostExecutablePath == null) {
            hostExecutablePath =
                try {
                    java.nio.file.Path
                        .of("/proc/self/exe")
                        .toRealPath()
                        .toString()
                } catch (_: Exception) {
                    null
                }
        }
        val cl = ProfilerAckPreload::class.java.classLoader
        for (name in requiredBinaryNames) {
            Class.forName(name, true, cl)
        }
        // Initialize offer, takeOrNull and close before TSYNC can filter their class I/O.
        val queue = TraceEventQueue(1)
        val warmup = TraceEvent.Generic(Tid(1), "GETPID", emptyList())
        check(queue.offer(warmup))
        queue.close()
        check(queue.takeOrNull() === warmup)
        check(queue.takeOrNull() == null)
        val openWarmup = TraceEvent.Open(Tid(1), "OPENAT", "/warmup", 0L, 0)
        openWarmup.jvmStackTrace = arrayOf(StackTraceElement("dev.mazewall.profiler.Warmup", "run", "Warmup.kt", 1))
        val _ = shouldDeduplicateTraceEvent(
            event = openWarmup,
            pathCache = LinkedHashMap(),
            maxDedupEntries = 1,
            logger = Logger.getLogger(ProfilerAckPreload::class.java.name),
            now = 0L,
        )
        val _ = BobCompiler.compileObservations(
            listOf(
                ProfileObservation.fromTraceEvent(openWarmup),
                ProfileObservation.Connect(
                    ObservationCorrelation(0, Tid(1)),
                    ObservationSource.USER_NOTIF,
                    NetworkEndpoint("udp:127.0.0.1", WARMUP_PORT),
                ),
            ),
        )
    }
}
