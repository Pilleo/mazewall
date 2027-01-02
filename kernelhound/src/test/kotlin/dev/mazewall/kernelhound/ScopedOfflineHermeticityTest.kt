@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.api.SbobEffect
import dev.mazewall.kernelhound.api.ScopeOptions
import dev.mazewall.kernelhound.api.ScopedProfiler
import dev.mazewall.kernelhound.internal.testing.TestSupervisorLauncher
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.seccomp.UserNotifDaemonRole
import dev.mazewall.seccomp.UserNotifDaemonSeccompComposer
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.parallel.ResourceLock
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

/**
 * Zero-privilege (`RuntimeDefault`-safe) Layer 1 hermeticity tests verifying Mazewall's
 * offline compilation, simulation, and SBOB export paths never emit TCP traffic or touch `io_uring`.
 */
@ResourceLock("mazewall-profiler")
class ScopedOfflineHermeticityTest {
    private fun requireScopedProfilerSkipNonLinuxFailLinux() {
        if (!TestSupervisorLauncher.isLinuxOs()) {
            assumeTrue(false, "ScopedProfiler (Layer 1) requires Linux (current OS: ${System.getProperty("os.name")})")
        } else {
            assertTrue(ScopedProfiler.isSupported(), "ScopedProfiler (Layer 1) must be supported on Linux")
        }
    }

    @Test
    fun `BPF and daemon seccomp compilation and simulation stay offline with zero io_uring`() {
        requireScopedProfilerSkipNonLinuxFailLinux()
        val sbob =
            ScopedProfiler.capture("offline-bpf-compile") {
                val assessmentNoNet = ContainedExecutors.assessOnProcess(
                    ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build(),
                )
                val assessmentNoExec = ContainedExecutors.assessOnProcess(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
                assertTrue(assessmentNoNet.toString().isNotEmpty())
                assertTrue(assessmentNoExec.toString().isNotEmpty())
                for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
                    for (role in UserNotifDaemonRole.entries) {
                        val program = UserNotifDaemonSeccompComposer.compile(arch, role, hostTargetPid = 1234, hostTargetPgid = 1234)
                        val verdict = BpfSimulator.simulate(program.instructions, Syscall.IO_URING_SETUP.numberFor(arch), arch.audit)
                        assertEquals(NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM, verdict)
                    }
                }
            }
        sbob.assertNoTcp()
        assertTrue(sbob.effects.isEmpty(), "Expected zero OS-boundary effects: ${sbob.effects}")
        assertFalse(sbob.jfrRingWrapped, "Clean offline scope must not wrap JFR ring")
    }

    @Test
    fun `positive control detects loopback TCP transfer when in-JVM listening socket exclusion is disabled`() {
        requireScopedProfilerSkipNonLinuxFailLinux()
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { server ->
            val port = server.localPort
            val acceptThread =
                Thread.ofPlatform().daemon(true).name("scoped-positive-control").start {
                    try {
                        server.accept().use { accepted -> accepted.getInputStream().readAllBytes() }
                    } catch (_: Exception) {
                        // Server closed during teardown.
                    }
                }
            var client: Socket? = null
            try {
                val options = ScopeOptions.builder().excludeInJvmListeningSockets(false).build()
                val sbob =
                    ScopedProfiler.capture("positive-control-tcp", options) {
                        val socket = Socket(InetAddress.getLoopbackAddress(), port)
                        client = socket
                        socket.getOutputStream().write("mazewall-probe".toByteArray(StandardCharsets.UTF_8))
                        socket.getOutputStream().flush()
                    }
                assertThrows(SbobAssertionError::class.java) { sbob.assertNoTcp() }
                sbob.assertOnlyTcpTo("127.0.0.1", port).assertMaxActiveSockets(port, 1)
                assertTrue(
                    sbob.effects.any { it is SbobEffect.TcpTransfer && it.bytesDelta > 0L },
                    "Expected positive TCP byte transfer effect: ${sbob.effects}",
                )
            } finally {
                client?.close()
                server.close()
                acceptThread.join(TimeUnit.SECONDS.toMillis(5))
            }
        }
    }
}
