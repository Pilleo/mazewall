package dev.mazewall.profiler

import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.StackFrameDetail
import dev.mazewall.profiler.api.TraceEvent
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class StackFrameDetailRoundTripTest {
    @Test
    fun `descriptor and bci round-trip through json and are omitted when absent`() {
        val withDetails = TraceEvent.Generic(Tid(7), "OPENAT", listOf(-100L, 0L, 0x80000L, 0L))
        val stack =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "openat0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("com.example.Reader", "open", "Reader.java", 42),
            )
        withDetails.jvmStackTrace = stack
        withDetails.stackFrameDetails =
            listOf(
                StackFrameDetail(descriptor = "(IJII)I", bci = null),
                StackFrameDetail(descriptor = "(Ljava/lang/String;)I", bci = 14L),
            )
        val bob = BillOfBehavior(syscalls = setOf(Syscall.OPENAT), stackProfile = mapOf(withDetails to listOf(stack)))
        val json = bob.encodeBehaviorJson()
        assertTrue(json.contains("\"descriptor\": \"(IJII)I\""), json)
        assertTrue(json.contains("\"bci\": 14"), json)
        assertTrue(json.contains("\"openFlagsEvidenceValue\": 524288"), json)

        val decoded = BillOfBehavior.decodeJson(json, requireKnownSyscalls = true)
        val decodedEvent = decoded.stackProfile.keys.single()
        val decodedDetails = checkNotNull(decodedEvent.stackFrameDetails)
        assertEquals(2, decodedDetails.size)
        assertEquals("(IJII)I", decodedDetails[0].descriptor)
        assertNull(decodedDetails[0].bci)
        assertEquals("(Ljava/lang/String;)I", decodedDetails[1].descriptor)
        assertEquals(14L, decodedDetails[1].bci)

        val plain = TraceEvent.Generic(Tid(8), "READ", listOf(3L, 0L, 16L))
        val plainStack = arrayOf(StackTraceElement("com.example.Reader", "read", "Reader.java", 10))
        val plainJson = BillOfBehavior(syscalls = setOf(Syscall.READ), stackProfile = mapOf(plain to listOf(plainStack))).encodeBehaviorJson()
        assertFalse(plainJson.contains("\"descriptor\""), plainJson)
        assertFalse(plainJson.contains("\"bci\""), plainJson)
        val plainDecoded = BillOfBehavior.decodeJson(plainJson, requireKnownSyscalls = true)
        assertNull(
            plainDecoded.stackProfile.keys
                .single()
                .stackFrameDetails,
        )
    }
}
