package io.mazewall.profiler.api

import io.mazewall.profiler.internal.engine.SessionEvent
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertIs

class TraceEventAndSessionEventTest {
    @Test
    fun `test SessionEvent functionality`() {
        val notified = SessionEvent.Notified(100L, 1234L, 2L)
        val eventSent = SessionEvent.EventSent(200L, 1234L)
        val ackReceived = SessionEvent.AckReceived(300L, 1234L)
        val continueReplied = SessionEvent.ContinueReplied(400L, 1234L, 0L)
        val errorReplied = SessionEvent.ErrorReplied(500L, 1234L, 104)

        assertIs<SessionEvent.Notified>(notified)
        assertEquals(2L, notified.syscall)
        assertEquals(200L, eventSent.timestampNanos)
        assertEquals(1234L, ackReceived.threadId)
        assertEquals(0L, continueReplied.valToReply)
        assertEquals(104, errorReplied.errno)
    }

    data class TraceEventCase(
        val syscallName: String,
        val args: LongArray,
        val paths: List<String>,
        val verify: (TraceEvent) -> Unit,
    ) {
        override fun toString(): String = syscallName
    }

    @ParameterizedTest(name = "TraceEvent instantiation for {0}")
    @MethodSource("traceEventCases")
    fun `trace event factory instantiates expected subtype with equal invoke copy`(case: TraceEventCase) {
        val event = TraceEvent(
            tidValue = 1234,
            syscallName = case.syscallName,
            args = case.args,
            paths = case.paths,
            stackTrace = null,
        )
        case.verify(event)

        val event2 = TraceEvent.invoke(
            tidValue = 1234,
            syscallName = case.syscallName,
            args = case.args,
            paths = case.paths,
            stackTrace = null,
        )
        assertEquals(event, event2)
        assertEquals(event.hashCode(), event2.hashCode())
    }

    companion object {
        @JvmStatic
        fun traceEventCases(): Stream<TraceEventCase> =
            Stream.of(
            TraceEventCase(
                syscallName = "OPENAT",
                args = longArrayOf(1, 2, 3),
                paths = listOf("/tmp/test"),
            ) { event ->
                val openEvent = assertIs<TraceEvent.Open>(event)
                assertEquals(1234, openEvent.tid.value)
                assertEquals("OPENAT", openEvent.syscallName)
                assertEquals("/tmp/test", openEvent.path)
                assertTrue(openEvent.paths.contains("/tmp/test"))
            },
            TraceEventCase(
                syscallName = "EXECVE",
                args = longArrayOf(1, 2, 3),
                paths = listOf("/bin/sh"),
            ) { event ->
                val execEvent = assertIs<TraceEvent.Exec>(event)
                assertEquals("EXECVE", execEvent.syscallName)
                assertEquals("/bin/sh", execEvent.path)
            },
            TraceEventCase(
                syscallName = "MMAP",
                args = longArrayOf(0, 4096, 7, 34, -1, 0),
                paths = emptyList(),
            ) { event ->
                val mmapEvent = assertIs<TraceEvent.Mmap>(event)
                assertTrue(mmapEvent.isExecutable)
                assertEquals(4096L, mmapEvent.len)
                assertEquals(MmapProtection(7), mmapEvent.protection)
                assertEquals(MmapFlags(34), mmapEvent.mappingFlags)
                assertEquals(MmapFileDescriptor(-1), mmapEvent.fileDescriptor)
            },
            TraceEventCase(
                syscallName = "SOCKET",
                args = longArrayOf(2, 1, 0),
                paths = emptyList(),
            ) { event ->
                val socketEvent = assertIs<TraceEvent.Socket>(event)
                assertTrue(socketEvent.isIpSocket)
                assertEquals(2, socketEvent.domain)
            },
            TraceEventCase(
                syscallName = "MKDIR",
                args = longArrayOf(),
                paths = listOf("/tmp/newdir"),
            ) { event ->
                val fsEvent = assertIs<TraceEvent.FsMutation>(event)
                assertEquals("MKDIR", fsEvent.syscallName)
                assertTrue(fsEvent.paths.contains("/tmp/newdir"))
            },
            TraceEventCase(
                syscallName = "UNKNOWN",
                args = longArrayOf(),
                paths = emptyList(),
            ) { event ->
                val genericEvent = assertIs<TraceEvent.Generic>(event)
                assertEquals("UNKNOWN", genericEvent.syscallName)
            },
        )
    }
}
