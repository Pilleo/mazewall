package io.mazewall.profiler.internal.scoped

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
        val v4 = HarnessExclusionDetector.parseProcNetTcpLines(v4Lines, isV6 = false)
        assertEquals(1, v4.size)
        assertEquals(12345L, v4["127.0.0.1:40000->127.0.0.1:5432"])

        val v6Lines = listOf(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 0000000000000000FFFF00000100007F:A000 00000000000000000000000001000000:1538 01 00000000:00000000 00:00000000 00000000  1000        0 99999 1",
            "   1: B80D0120000000000000000001000000:1F90 B80D0120000000000000000002000000:1538 01 00000000:00000000 00:00000000 00000000  1000        0 55555 1",
        )
        val v6 = HarnessExclusionDetector.parseProcNetTcpLines(v6Lines, isV6 = true)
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
}
