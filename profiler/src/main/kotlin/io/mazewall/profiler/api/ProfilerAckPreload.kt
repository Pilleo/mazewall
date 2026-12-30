package io.mazewall.profiler.api

import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.daemon.SeccompStreamEnd
import io.mazewall.profiler.compiler.BobCompiler
import io.mazewall.profiler.compiler.ClassifiedEndpoint
import io.mazewall.profiler.compiler.EndpointClassifier
import io.mazewall.profiler.compiler.ExplicitTransportProtocol
import io.mazewall.profiler.compiler.LinuxOpenFlags
import io.mazewall.profiler.compiler.OpenAccessMode
import io.mazewall.profiler.internal.ConnectResolutionWire
import io.mazewall.profiler.internal.OpenHowWire
import io.mazewall.profiler.internal.PathResolutionWire
import io.mazewall.profiler.internal.ProcessContextWire
import io.mazewall.profiler.internal.ProfilerTraceListener
import io.mazewall.profiler.internal.TraceEventDecodeResult
import io.mazewall.profiler.internal.TraceEventDecoder
import io.mazewall.profiler.internal.TraceEventQueue
import io.mazewall.profiler.internal.TraceListenerEvent
import io.mazewall.profiler.internal.TraceListenerState
import io.mazewall.profiler.internal.TraceStreamEndWire
import io.mazewall.profiler.internal.decoder.ConnectResolution
import io.mazewall.profiler.internal.shouldDeduplicateTraceEvent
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
            io.mazewall.profiler.internal.TraceAttributionHelpers::class.java.name,
            io.mazewall.profiler.internal.engine.SubprocessSocketInspector::class.java.name,
            "io.mazewall.profiler.internal.engine.SubprocessSocketInspectorKt",
            io.mazewall.profiler.internal.engine.SocketKind::class.java.name,
            io.mazewall.profiler.internal.engine.SocketKind.Tcp::class.java.name,
            io.mazewall.profiler.internal.engine.SocketKind.Udp::class.java.name,
            io.mazewall.profiler.internal.engine.SocketKind.Sctp::class.java.name,
            io.mazewall.profiler.internal.engine.SocketKind.Raw::class.java.name,
            io.mazewall.profiler.internal.engine.SocketKind.LocalOrNetlink::class.java.name,
            io.mazewall.profiler.internal.engine.SocketKind.Unknown::class.java.name,
            io.mazewall.ffi.DecodedSocketType::class.java.name,
            io.mazewall.ffi.SocketSemantics::class.java.name,
            io.mazewall.ffi.SocketSemantics.Stream::class.java.name,
            io.mazewall.ffi.SocketSemantics.Datagram::class.java.name,
            io.mazewall.ffi.SocketSemantics.Raw::class.java.name,
            io.mazewall.ffi.SocketSemantics.Seqpacket::class.java.name,
            io.mazewall.ffi.SocketSemantics.Unknown::class.java.name,
            io.mazewall.profiler.internal.SocketCloseState::class.java.name,
            io.mazewall.profiler.internal.SocketCloseState.Open::class.java.name,
            io.mazewall.profiler.internal.SocketCloseState.Closed::class.java.name,
            io.mazewall.profiler.internal.SocketCloseState.FailedRetryable::class.java.name,
            io.mazewall.profiler.internal.ArenaCloseState::class.java.name,
            io.mazewall.profiler.internal.ArenaCloseState.Open::class.java.name,
            io.mazewall.profiler.internal.ArenaCloseState.Closing::class.java.name,
            io.mazewall.profiler.internal.ArenaCloseState.Closed::class.java.name,
            io.mazewall.profiler.internal.BoundedSessionEvidence::class.java.name,
            io.mazewall.profiler.internal.ProfilerRetentionLimits::class.java.name,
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
            "io.mazewall.profiler.api.ExecArgvResolutionKt",
            io.mazewall.profiler.compiler.SbobObservationEvidence::class.java.name,
            io.mazewall.profiler.compiler.ObservedOpenDetail::class.java.name,
            io.mazewall.profiler.compiler.ObservedExecDetail::class.java.name,
            io.mazewall.profiler.compiler.ObservedTransportProtocol::class.java.name,
            io.mazewall.profiler.compiler.ObservedBindKind::class.java.name,
            LinuxOpenFlags::class.java.name,
            LinuxOpenFlags.ArchFlagBits::class.java.name,
            io.mazewall.ffi.NativeConstants::class.java.name,
            io.mazewall.ffi.ArchOpenFlags::class.java.name,
            io.mazewall.ffi.DecodedOpenFlags::class.java.name,
            io.mazewall.ffi.OpenAccessMode::class.java.name,
            io.mazewall.ffi.OpenFlagBit::class.java.name,
            io.mazewall.ffi.SocketFamily::class.java.name,
            io.mazewall.ffi.SocketFamily.Unspec::class.java.name,
            io.mazewall.ffi.SocketFamily.Unix::class.java.name,
            io.mazewall.ffi.SocketFamily.Inet::class.java.name,
            io.mazewall.ffi.SocketFamily.Inet6::class.java.name,
            io.mazewall.ffi.SocketFamily.Netlink::class.java.name,
            io.mazewall.ffi.SocketFamily.Unknown::class.java.name,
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
            "io.mazewall.profiler.api.SyscallPaths",
            "io.mazewall.profiler.api.SyscallEventKt",
            "io.mazewall.profiler.api.PathResolutionKt",
            "io.mazewall.profiler.internal.decoder.ConnectResolutionKt",
            "io.mazewall.profiler.api.ProfilerSessionKt",
            "io.mazewall.profiler.api.TraceEventKt",
            "io.mazewall.profiler.internal.TraceEventDecoderKt",
            "io.mazewall.profiler.internal.TraceEventDeduplicatorKt",
            "io.mazewall.profiler.internal.DecodedTraceEvent",
            io.mazewall.profiler.internal.CollectionOutcome::class.java.name,
            io.mazewall.profiler.internal.ListenerRuntimeState::class.java.name,
            io.mazewall.profiler.internal.DrainLifecycle::class.java.name,
            io.mazewall.profiler.internal.ProfilerSyscallCatalog::class.java.name,
            io.mazewall.profiler.internal.BenchmarkRawSyscallDiagnostics::class.java.name,
            io.mazewall.profiler.internal.BenchmarkRawSyscallDiagnostics.Capture::class.java.name,
            io.mazewall.profiler.internal.BenchmarkRawSyscallDiagnostics.Record::class.java.name,
            io.mazewall.profiler.internal.TraceListenerProtocolException::class.java.name,
            io.mazewall.profiler.internal.TraceCommandWriteResult.Written::class.java.name,
            io.mazewall.profiler.internal.TraceCommandWriteResult::class.java.name,
            io.mazewall.profiler.internal.TraceCommandWriteResult.Companion::class.java.name,
            io.mazewall.profiler.internal.TraceCommandWriteResult.NativeFailure::class.java.name,
            io.mazewall.profiler.internal.TraceCommandWriteResult.ShortWrite::class.java.name,
            io.mazewall.profiler.internal.TraceCommandWriteResult.Threw::class.java.name,
            "io.mazewall.profiler.internal.ProfilerTraceListenerStateKt",
            io.mazewall.profiler.internal.ListenerStartupCoordinator::class.java.name,
            io.mazewall.profiler.internal.ThreadDrainOutcome::class.java.name,
            io.mazewall.profiler.internal.DrainAcquisition::class.java.name,
            io.mazewall.profiler.internal.DrainAcquisition.Unstarted::class.java.name,
            io.mazewall.profiler.internal.DrainAcquisition.Await::class.java.name,
            io.mazewall.profiler.internal.DrainAcquisition.Owned::class.java.name,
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
        openWarmup.jvmStackTrace = arrayOf(StackTraceElement("io.mazewall.profiler.Warmup", "run", "Warmup.kt", 1))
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
