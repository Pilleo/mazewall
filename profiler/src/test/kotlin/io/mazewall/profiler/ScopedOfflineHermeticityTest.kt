@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler

import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.seccomp.BpfSimulator
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BillOfBehavior
import io.mazewall.profiler.api.SbobAssertionError
import io.mazewall.profiler.api.SbobEffect
import io.mazewall.profiler.api.ScopeOptions
import io.mazewall.profiler.api.ScopedProfiler
import io.mazewall.profiler.compiler.BobCompiler
import io.mazewall.profiler.compiler.StraceLogParser
import io.mazewall.sbob.runtime.SbobParser
import io.mazewall.seccomp.UserNotifDaemonRole
import io.mazewall.seccomp.UserNotifDaemonSeccompComposer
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
@ResourceLock("mazewall-scoped-sbob")
class ScopedOfflineHermeticityTest {
    @Test
    fun `BPF and daemon seccomp compilation and simulation stay offline with zero io_uring`() {
        assumeTrue(ScopedProfiler.isSupported(), "ScopedProfiler (Layer 1) unavailable on this host")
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
    fun `BoB compilation, SBOB RuntimeProfile YAML export, and spec projection stay offline`() {
        assumeTrue(ScopedProfiler.isSupported(), "ScopedProfiler (Layer 1) unavailable on this host")
        val straceSample =
            """
            1001 openat(AT_FDCWD, "/tmp/app/config.json", O_RDONLY|O_CLOEXEC) = 3
            1001 connect(4, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.216.34")}, 16) = 0
            """.trimIndent()
        val sbob =
            ScopedProfiler.capture("offline-sbob-compile") {
                val observations = StraceLogParser.parse(straceSample)
                val bob1 = BobCompiler.compileObservations(observations)
                val bob2 = bob1 + bob1
                val yaml = bob2.toRuntimeProfileYaml("offline-hermeticity")
                val parsed = SbobParser.parseRuntimeProfile(yaml)
                val projected = SbobParser.project(
                    parsed,
                    io.mazewall.enforcer.api.ProcessPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .build(),
                    denyExecutableMappings = false,
                )
                assertTrue(projected.policy.isSyscallAllowed(Syscall.OPENAT))
            }
        sbob.assertNoTcp()
        assertTrue(sbob.effects.isEmpty(), "Expected zero OS-boundary effects: ${sbob.effects}")
        assertFalse(sbob.jfrRingWrapped, "Clean offline scope must not wrap JFR ring")
    }

    @Test
    fun `positive control detects loopback TCP transfer when in-JVM listening socket exclusion is disabled`() {
        assumeTrue(ScopedProfiler.isSupported(), "ScopedProfiler (Layer 1) unavailable on this host")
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
