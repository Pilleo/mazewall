package io.mazewall.profiler.jvmtiebpf.agent

import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import kotlin.test.assertTrue

class HostPidGateTest {
    @Test
    fun `initial pid namespace link is accepted and cgroup strings or foreign links are refused`() {
        assertDoesNotThrow { HostPidGate.requireInitialNamespace("pid:[4026531836]") }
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
        assertThrows(IllegalArgumentException::class.java) {
            HostPidGate.requireInitialNamespace("0::/../../init.scope\n")
        }
        assertThrows(IllegalArgumentException::class.java) {
            HostPidGate.requireInitialNamespace("0::/init.scope\n")
        }
        assertThrows(IllegalArgumentException::class.java) {
            HostPidGate.requireInitialNamespace("pid:[4026539999]")
        }
    }
}
