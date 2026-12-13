package io.mazewall.profiler.internal.agent

import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import kotlin.test.assertTrue

class HostPidGateTest {
    @Test
    fun `host init cgroup is accepted and a container pid 1 is refused`() {
        assertDoesNotThrow { HostPidGate.requireInitialNamespace("0::/init.scope\n") }
        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                HostPidGate.requireInitialNamespace("0::/docker/abc\n")
            }
        assertTrue(failure.message!!.contains("--pid=host"))
        assertThrows(IllegalArgumentException::class.java) {
            HostPidGate.requireInitialNamespace("0::/containerd/abc\n")
        }
        assertThrows(IllegalArgumentException::class.java) {
            HostPidGate.requireInitialNamespace("0::/\n")
        }
        assertDoesNotThrow { HostPidGate.requireInitialNamespace("0::/../../init.scope\n") }
    }
}
