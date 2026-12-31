package dev.mazewall.profiler

import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.Profiler
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import org.junit.jupiter.api.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.channels.DatagramChannel
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class UserNotifParityIntegrationTest {
    @Test
    fun `user notif captures bindEndpoint per-event UDP and TCP protocols and ProcessBuilder exec stack`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "parityBody")
    }

    fun parityBody() {
        val result =
            Profiler.profile(processWide = true, captureStackTraces = true) {
                ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { server ->
                    val port = server.localPort
                    Socket().use { client ->
                        client.connect(InetSocketAddress("127.0.0.1", port), 3000)
                    }
                }
                DatagramChannel.open().use { ch ->
                    ch.connect(InetSocketAddress("127.0.0.1", 19999))
                }
                val proc = ProcessBuilder("/bin/echo", "parity-ok").start()
                assertEquals(0, proc.waitFor())
            }

        val json = ProfileDocument.from(result).toJson()
        assertTrue(json.contains("\"bindEndpoint\": \"127.0.0.1:"), "Expected bindEndpoint in profile doc:\n$json")

        val udpEndpoint = NetworkEndpoint("127.0.0.1", 19999)
        assertEquals(
            setOf(ObservedTransportProtocol.UDP),
            result.behavior.sbobEvidence.connectProtocols[udpEndpoint],
            "Expected UDP protocol for 127.0.0.1:19999 on same thread, got: ${result.behavior.sbobEvidence.connectProtocols}",
        )
        assertFalse(
            result.behavior.connects.any { it.port != 19999 && result.behavior.sbobEvidence.connectProtocols[it] == setOf(ObservedTransportProtocol.UDP) },
            "TCP connect must not be misclassified as UDP",
        )

        // Under host Yama ptrace_scope >= 1 without CAP_SYS_PTRACE, reading child execve pointers
        // fails with EPERM. CI/privileged runs verify full ProcessBuilder exec stack attribution.
        val yamaScope =
            try {
                java.nio.file.Files
                    .readString(
                        java.nio.file.Path
                        .of("/proc/sys/kernel/yama/ptrace_scope"),
                    ).trim()
                    .toIntOrNull()
            } catch (_: java.io.IOException) {
                null
            }
        if (yamaScope == 0) {
            assertTrue(result.behavior.execs.contains("/bin/echo"), "Expected /bin/echo in execs: ${result.behavior.execs}")
            val echoEntry =
                result.behavior.stackProfile.entries.firstOrNull { (ev, _) ->
                    ev.syscallName.equals("EXECVE", ignoreCase = true) && ev.paths.contains("/bin/echo")
                }
            assertTrue(echoEntry != null, "Expected EXECVE /bin/echo in stackProfile")
            val hasParityCaller =
                echoEntry.value.any { frames ->
                    frames.any { it.className.contains("UserNotifParityIntegrationTest") }
                }
            assertTrue(hasParityCaller, "Expected UserNotifParityIntegrationTest frame on EXECVE /bin/echo stack")
            val hasSentinel =
                result.behavior.stackProfile.values.any { traces ->
                    traces.any { frames -> frames.any { it.className.contains("<untracked_descendant_thread>") } }
                }
            assertFalse(hasSentinel, "Must not emit <untracked_descendant_thread> sentinel for ProcessBuilder child")
        }
    }
}
