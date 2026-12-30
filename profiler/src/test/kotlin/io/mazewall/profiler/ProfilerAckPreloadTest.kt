package io.mazewall.profiler.api

import io.mazewall.platform.engine.*
import io.mazewall.platform.syscall.*
import io.mazewall.profiler.api.*
import io.mazewall.profiler.internal.decoder.ConnectResolution
import org.junit.jupiter.api.Test
import kotlin.test.assertTrue

class ProfilerAckPreloadTest {
    @Test
    fun `preload covers every sealed parser and operand outcome variant`() {
        val roots = listOf(
            io.mazewall.profiler.internal.TraceListenerState::class,
            io.mazewall.profiler.internal.TraceListenerEvent::class,
            io.mazewall.profiler.internal.TraceEventDecodeResult::class,
            io.mazewall.profiler.internal.DrainAcquisition::class,
            TraceEvent::class,
            PathResolution::class,
            PathResolutionFailure.Reason::class,
            ConnectResolution::class,
            ExecArgvResolution::class,
            OpenFlagsEvidence::class,
            AddressFamily::class,
            io.mazewall.ffi.SocketFamily::class,
            io.mazewall.profiler.compiler.ClassifiedEndpoint::class,
        )
        for (root in roots) {
            for (type in listOf(root.java) + root.java.permittedSubclasses.orEmpty()) {
                assertTrue(type.name in ProfilerAckPreload.requiredBinaryNames, "ACK path type was omitted from pre-install initialization: ${type.name}")
            }
        }
        ProfilerAckPreload.ensureLoaded()
    }

    @Test
    fun `preload initializes result and listener state types`() {
        ProfilerAckPreload.ensureLoaded()
        val cl = ProfilerAckPreload::class.java.classLoader
        for (name in ProfilerAckPreload.requiredBinaryNames) {
            Class.forName(name, false, cl)
        }
        assertTrue(ProfilerAckPreload.requiredBinaryNames.any { it.endsWith("ProfilingResult") })
        assertTrue(ProfilerAckPreload.requiredBinaryNames.any { it.contains("TraceListenerState") })
        assertTrue(ProfilerAckPreload.requiredBinaryNames.any { it.endsWith("TraceEvent\$Open") || it.endsWith("TraceEvent.Open") })
        assertTrue(io.mazewall.profiler.compiler.LinuxOpenFlags::class.java.name in ProfilerAckPreload.requiredBinaryNames)
        assertTrue(io.mazewall.profiler.compiler.OpenAccessMode::class.java.name in ProfilerAckPreload.requiredBinaryNames)
        assertTrue(io.mazewall.profiler.internal.ProfilerSyscallCatalog::class.java.name in ProfilerAckPreload.requiredBinaryNames)
        assertTrue("io.mazewall.profiler.internal.ProfilerTraceListenerStateKt" in ProfilerAckPreload.requiredBinaryNames)
        assertTrue(io.mazewall.profiler.internal.ListenerStartupCoordinator::class.java.name in ProfilerAckPreload.requiredBinaryNames)
        assertTrue(io.mazewall.profiler.internal.ThreadDrainOutcome::class.java.name in ProfilerAckPreload.requiredBinaryNames)
    }
}
