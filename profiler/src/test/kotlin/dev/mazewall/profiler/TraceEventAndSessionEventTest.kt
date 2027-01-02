package dev.mazewall.profiler.api

import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.socket.ConnectResolution
import dev.mazewall.profiler.internal.engine.SessionEvent
import dev.mazewall.profiler.internal.engine.behavioralKey
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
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

    internal data class TraceEventCase(
        val syscallName: String,
        val args: LongArray,
        val paths: List<String>,
        val verify: (TraceEvent) -> Unit,
    ) {
        override fun toString(): String = syscallName
    }

    @ParameterizedTest(name = "TraceEvent instantiation for {0}")
    @MethodSource("traceEventCases")
    internal fun `trace event factory instantiates expected subtype with equal invoke copy`(case: TraceEventCase) {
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
        @JvmName("traceEventCases")
        internal fun traceEventCases(): Stream<TraceEventCase> =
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

    @Test
    fun `behavioralKey distinguishes resolution evidence Exec copy drops stale argv and invoke is case-insensitive`() {
        val connectA = TraceEvent.Generic(Tid(1), "CONNECT", listOf(3L)).also {
            it.attachConnectEvidence(ConnectResolution.Resolved(NetworkEndpoint("127.0.0.1", 80)))
        }
        val connectB = TraceEvent.Generic(Tid(1), "CONNECT", listOf(3L)).also {
            it.attachConnectEvidence(ConnectResolution.Resolved(NetworkEndpoint("127.0.0.1", 443)))
        }
        assertFalse(connectA.behavioralKey() == connectB.behavioralKey())

        val openComplete = TraceEvent.Open(Tid(1), "OPENAT", "/tmp/x", 0L, 0, openFlagsEvidence = OpenFlagsEvidence.Complete(0L))
        val openIncomplete = TraceEvent.Open(Tid(1), "OPENAT", "/tmp/x", 0L, 0, openFlagsEvidence = OpenFlagsEvidence.Incomplete(0L, setOf("open_how.flags")))
        assertFalse(openComplete.behavioralKey() == openIncomplete.behavioralKey())

        val execResolved = TraceEvent.Exec(Tid(1), "EXECVE", "/bin/ls").also {
            it.attachExecArgvEvidence(ExecArgvResolution.Resolved(listOf("/bin/ls", "-la")))
        }
        val execCopied = execResolved.copy(path = "/bin/cat")
        assertEquals(null, execCopied.argv)

        val execFailed = TraceEvent.Exec(Tid(1), "EXECVE", "/bin/ls").also {
            it.attachExecArgvEvidence(ExecArgvResolution.Failed(ExecArgvResolution.Reason.MEMORY_READ_FAILED, "EPERM"))
        }
        val execNotApplicable = TraceEvent.Exec(Tid(1), "EXECVE", "/bin/ls").also {
            it.attachExecArgvEvidence(ExecArgvResolution.NotApplicable)
        }
        assertFalse(execFailed == execNotApplicable)
        assertFalse(execFailed.behavioralKey() == execNotApplicable.behavioralKey())

        val lowerOpen = TraceEvent(1, "open", longArrayOf(0L, 0L), listOf("/tmp/a"))
        assertIs<TraceEvent.Open>(lowerOpen)
    }
}
