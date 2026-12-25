package io.mazewall.profiler.jvmtiebpf.agent

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class AgentLaunchTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `launch argument waits on a gate and definitions are created by the runner`() {
        val gate = directory.resolve("ready")
        val definitions = directory.resolve("definitions.mzse")
        val argument = AgentProfiler.agentPathArgument(Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so"), definitions, gate)
        assertTrue(argument.contains("ready-gate=$gate"))
        assertFalse(Files.exists(definitions))
        val created = AgentProfiler.prepareOwnedFiles(directory)
        assertTrue(created.definitions.startsWith(directory))
        assertFalse(Files.exists(created.definitions))
        assertFalse(Files.exists(created.readyGate))
    }
}
