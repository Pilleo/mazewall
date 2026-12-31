package dev.mazewall.profiler.jvmtiebpf.agent

import dev.mazewall.profiler.jvmtiebpf.attribution.PidNamespaceIdentity
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import kotlin.test.assertIs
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

    @Test
    fun `resolveNamespace distinguishes initial and container namespaces and rejects lstat inode mismatch`() {
        assertEquals(4026531836L, HostPidGate.parsePidNamespaceLink("pid:[4026531836]"))
        assertEquals(
            PidNamespaceResolution.Initial,
            HostPidGate.resolveNamespace("pid:[4026531836]", statDev = 5L, statIno = 4026531836L),
        )
        val container =
            assertIs<PidNamespaceResolution.Container>(
                HostPidGate.resolveNamespace("pid:[4026539999]", statDev = 5L, statIno = 4026539999L),
            )
        assertEquals(PidNamespaceIdentity(dev = 5L, ino = 4026539999L), container.identity)

        // lstat(2) returns the procfs symlink inode rather than the nsfs inode in pid:[...].
        assertThrows(IllegalArgumentException::class.java) {
            HostPidGate.resolveNamespace("pid:[4026539999]", statDev = 24L, statIno = 12345L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            HostPidGate.parsePidNamespaceLink("pid:[0]")
        }
        assertThrows(IllegalArgumentException::class.java) {
            HostPidGate.parsePidNamespaceLink("0::/docker/abc")
        }
    }

    @Test
    fun `resolveNamespaceFromProc follows nsfs symlink on current host`() {
        val resolved = HostPidGate.resolveNamespaceFromProc()
        assertTrue(
            resolved is PidNamespaceResolution.Initial || resolved is PidNamespaceResolution.Container,
        )
    }
}
