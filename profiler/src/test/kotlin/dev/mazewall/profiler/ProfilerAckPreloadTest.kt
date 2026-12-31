package dev.mazewall.profiler.api

import dev.mazewall.platform.engine.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.api.*
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import org.junit.jupiter.api.Test
import kotlin.test.assertTrue

class ProfilerAckPreloadTest {
    @Test
    fun `preload covers every sealed parser and operand outcome variant`() {
        val roots = listOf(
            dev.mazewall.profiler.internal.TraceListenerState::class,
            dev.mazewall.profiler.internal.TraceListenerEvent::class,
            dev.mazewall.profiler.internal.TraceEventDecodeResult::class,
            dev.mazewall.profiler.internal.DrainAcquisition::class,
            TraceEvent::class,
            PathResolution::class,
            PathResolutionFailure.Reason::class,
            ConnectResolution::class,
            ExecArgvResolution::class,
            OpenFlagsEvidence::class,
            AddressFamily::class,
            dev.mazewall.ffi.SocketFamily::class,
            dev.mazewall.profiler.compiler.ClassifiedEndpoint::class,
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
        assertTrue(dev.mazewall.profiler.compiler.LinuxOpenFlags::class.java.name in ProfilerAckPreload.requiredBinaryNames)
        assertTrue(dev.mazewall.profiler.compiler.OpenAccessMode::class.java.name in ProfilerAckPreload.requiredBinaryNames)
        assertTrue(dev.mazewall.profiler.internal.ProfilerSyscallCatalog::class.java.name in ProfilerAckPreload.requiredBinaryNames)
        assertTrue("dev.mazewall.profiler.internal.ProfilerTraceListenerStateKt" in ProfilerAckPreload.requiredBinaryNames)
        assertTrue(dev.mazewall.profiler.internal.ListenerStartupCoordinator::class.java.name in ProfilerAckPreload.requiredBinaryNames)
        assertTrue(dev.mazewall.profiler.internal.ThreadDrainOutcome::class.java.name in ProfilerAckPreload.requiredBinaryNames)
    }
}
