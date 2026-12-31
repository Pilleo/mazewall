package dev.mazewall.profiler.jvmtiebpf.agent

import dev.mazewall.profiler.jvmtiebpf.attribution.PidNamespaceIdentity
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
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

    @Test
    fun `verifyTargetBinary fails closed on NotMapped and on container Unreadable`() {
        val agent = Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so")
        val ns = PidNamespaceIdentity(dev = 4L, ino = 0xF000_0042L)
        assertDoesNotThrow {
            AgentProfiler.verifyTargetBinary(123, agent, ns) { _, _ ->
                UprobeBinaryVerification.Matched(Path.of("/proc/123/map_files/1000-2000"), 1L, 2L)
            }
        }
        assertThrows(IllegalStateException::class.java) {
            AgentProfiler.verifyTargetBinary(123, agent, null) { _, _ ->
                UprobeBinaryVerification.NotMapped(1L, 2L, 3)
            }
        }
        assertThrows(IllegalStateException::class.java) {
            AgentProfiler.verifyTargetBinary(123, agent, ns) { _, _ ->
                UprobeBinaryVerification.NotMapped(1L, 2L, 3)
            }
        }
        assertDoesNotThrow {
            AgentProfiler.verifyTargetBinary(123, agent, null) { _, _ ->
                UprobeBinaryVerification.Unreadable("EPERM")
            }
        }
        assertThrows(IllegalStateException::class.java) {
            AgentProfiler.verifyTargetBinary(123, agent, ns) { _, _ ->
                UprobeBinaryVerification.Unreadable("EPERM")
            }
        }
    }
}
