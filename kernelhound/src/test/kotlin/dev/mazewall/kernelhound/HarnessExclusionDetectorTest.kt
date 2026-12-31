@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.scoped

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.kernelhound.api.SocketIdentity
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class HarnessExclusionDetectorTest {
    @Test
    fun `parses proc net tcp and tcp6 little-endian hex tuples including full IPv6`() {
        val v4Lines = listOf(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 0100007F:9C40 0100007F:1538 01 00000000:00000000 00:00000000 00000000  1000        0 12345 1",
            "   1: malformed line",
            "   2: 0100007F:9C40 0100007F:1539 01 00000000:00000000 00:00000000 00000000  1000        0 0 1",
        )
        val v4 = ProcNetTcpParser.parseLines(v4Lines, isV6 = false)
        assertEquals(1, v4.size)
        assertEquals(12345L, v4["127.0.0.1:40000->127.0.0.1:5432"])

        val v6Lines = listOf(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 0000000000000000FFFF00000100007F:A000 00000000000000000000000001000000:1538 01 00000000:00000000 00:00000000 00000000  1000        0 99999 1",
            "   1: B80D0120000000000000000001000000:1F90 B80D0120000000000000000002000000:1538 01 00000000:00000000 00:00000000 00000000  1000        0 55555 1",
        )
        val v6 = ProcNetTcpParser.parseLines(v6Lines, isV6 = true)
        assertEquals(99999L, v6["127.0.0.1:40960->::1:5432"])
        assertEquals(55555L, v6["2001:db8:0:0:0:0:0:1:8080->2001:db8:0:0:0:0:0:2:5432"])
        assertNull(v6["127.0.0.1:1->127.0.0.1:2"])
    }

    @Test
    fun `extracts JDWP server and client legacy Xrunjdwp JMX and JMX RMI ports`() {
        val ports = HarnessExclusionDetector.parseDebugAndJmxPorts(
            listOf(
                "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005",
                "-agentlib:jdwp=transport=dt_socket,server=n,address=127.0.0.1:5006",
                "-Xrunjdwp:transport=dt_socket,server=y,address=5007",
                "-agentlib:jdwp=transport=dt_socket,server=y,address=99999",
                "-Dcom.sun.management.jmxremote.port=9010",
                "-Dcom.sun.management.jmxremote.rmi.port=9011",
                "-Dcom.sun.management.jmxremote.port=0",
                "-Xmx1g",
            ),
        )
        assertEquals(setOf(5005, 5007, 9010, 9011), ports.localPorts)
        assertEquals(setOf(5006), ports.remotePorts)
        assertTrue(99999 !in ports.localPorts)
    }

    @Test
    fun `detect skips ancestor scan proc net tcp and stdout probe when not a known test runner`() {
        val ancestorKey = SocketIdentity(1L, 100L)
        val jdwpKey = SocketIdentity(2L, 200L)
        val snap = TcpSnapshot(
            sockets = mapOf(
                ancestorKey to TcpSocketRecord(10, ancestorKey, 1, TcpEndpoint("127.0.0.1", 40000), TcpEndpoint("127.0.0.1", 5432), 0L),
                jdwpKey to TcpSocketRecord(11, jdwpKey, 1, TcpEndpoint("127.0.0.1", 5005), TcpEndpoint("127.0.0.1", 42000), 0L),
            ),
            listeningEndpoints = emptySet(),
            preExistingIoUringFds = emptySet(),
        )
        var snapshotCalls = 0
        var ancestorCalls = 0
        var tupleCalls = 0
        val fakeSensor =
            TcpConservationSensor(
                native = MockNativeEngine(),
                fdDirProvider = {
                    throw AssertionError("Must not invoke stdout probe when isKnownTestRunner is false")
                },
            )
        val detected = HarnessExclusionDetector.detect(
            sensor = fakeSensor,
            isKnownTestRunner = { false },
            ancestorInodesProvider = {
                ancestorCalls++
                setOf(12345L)
            },
            tupleToInodeProvider = {
                tupleCalls++
                mapOf("127.0.0.1:5432->127.0.0.1:40000" to 12345L)
            },
            jvmArgsProvider = { listOf("-agentlib:jdwp=transport=dt_socket,server=y,address=*:5005") },
            snapshotProvider = {
                snapshotCalls++
                snap
            },
        )
        assertEquals(1, snapshotCalls, "Must not invoke stdout probe when isKnownTestRunner is false")
        assertEquals(0, ancestorCalls, "Must not collect ancestor socket inodes when isKnownTestRunner is false")
        assertEquals(0, tupleCalls, "Must not parse /proc/net/tcp when isKnownTestRunner is false")
        assertEquals(setOf(jdwpKey), detected.excludedSocketKeys)
        assertEquals(setOf(5005), detected.excludedLocalPorts)
    }

    @Test
    fun `detect excludes ancestor loopback sockets only when isKnownTestRunner is true`() {
        val ancestorLoopback = SocketIdentity(1L, 100L)
        val nonLoopback = SocketIdentity(2L, 200L)
        val snap = TcpSnapshot(
            sockets = mapOf(
                ancestorLoopback to TcpSocketRecord(10, ancestorLoopback, 1, TcpEndpoint("127.0.0.1", 40000), TcpEndpoint("127.0.0.1", 5432), 0L),
                nonLoopback to TcpSocketRecord(11, nonLoopback, 1, TcpEndpoint("10.0.0.1", 40001), TcpEndpoint("10.0.0.2", 5432), 0L),
            ),
            listeningEndpoints = emptySet(),
            preExistingIoUringFds = emptySet(),
        )
        val fakeSensor = TcpConservationSensor(MockNativeEngine())
        val detected = HarnessExclusionDetector.detect(
            sensor = fakeSensor,
            isKnownTestRunner = { true },
            ancestorInodesProvider = { setOf(12345L) },
            tupleToInodeProvider = {
                mapOf(
                    "127.0.0.1:5432->127.0.0.1:40000" to 12345L,
                    "10.0.0.2:5432->10.0.0.1:40001" to 12345L,
                )
            },
            jvmArgsProvider = { emptyList() },
            snapshotProvider = { snap },
        )
        assertEquals(setOf(ancestorLoopback), detected.excludedSocketKeys)
    }

    @Test
    fun `isKnownTestRunner checks recognized JVM test runner properties`() {
        assertTrue(HarnessExclusionDetector.isKnownTestRunner { if (it == "org.gradle.test.worker") "1" else null })
        assertTrue(HarnessExclusionDetector.isKnownTestRunner { if (it == "surefire.test.class.path") "cp" else null })
        assertTrue(HarnessExclusionDetector.isKnownTestRunner { if (it == "idea.test.cyclic.buffer.size") "1024" else null })
        assertTrue(HarnessExclusionDetector.isKnownTestRunner { if (it == "sun.java.command") "com.intellij.rt.junit.JUnitStarter" else null })
        assertEquals(false, HarnessExclusionDetector.isKnownTestRunner { null })
    }
}
