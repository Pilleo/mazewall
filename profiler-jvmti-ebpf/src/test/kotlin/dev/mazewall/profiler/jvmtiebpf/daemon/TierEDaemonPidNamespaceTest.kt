package dev.mazewall.profiler.jvmtiebpf.daemon

import dev.mazewall.profiler.jvmtiebpf.agent.PidNamespaceResolution
import dev.mazewall.profiler.jvmtiebpf.attribution.PidNamespaceIdentity
import dev.mazewall.profiler.jvmtiebpf.attribution.TierEEmissionMode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicBoolean

class TierEDaemonPidNamespaceTest {
    private val sampleAttach =
        ControlCommand.Attach(
            pid = 4242,
            mode = AttachMode.AUTO,
            markerPath = "/opt/libmazewall_jvmti_ebpf_profiler.so",
            markerOffset = 0x100L,
            sessionTag = 0x4D5A,
            emissionMode = TierEEmissionMode.FULL_STREAM,
        )

    @Test
    fun `sessionOptions leaves pidNamespace null in initial PID namespace`() {
        val service =
            TierEDaemonService(
                stopRequested = AtomicBoolean(false),
                pidNamespaceResolver = { PidNamespaceResolution.Initial },
            )
        assertNull(service.sessionOptions(sampleAttach).pidNamespace)
    }

    @Test
    fun `sessionOptions forwards PidNamespaceIdentity in container PID namespace`() {
        val identity = PidNamespaceIdentity(dev = 4L, ino = 0xF000_0099L)
        val service =
            TierEDaemonService(
                stopRequested = AtomicBoolean(false),
                pidNamespaceResolver = { PidNamespaceResolution.Container(identity) },
            )
        assertEquals(identity, service.sessionOptions(sampleAttach).pidNamespace)
    }
}
