package dev.mazewall.ffi.internal

import org.junit.jupiter.api.Assertions.assertEquals
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout.JAVA_BYTE
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG

internal class RealNativeStackContextsTransport {
    val operations = java.util.Collections.synchronizedList(mutableListOf<Int>())
    val bridgeCalls = java.util.Collections.synchronizedList(mutableListOf<String>())
    var registerBarrier: java.util.concurrent.CyclicBarrier? = null
    var prepareWorkerFailure: Throwable? = null
    var mutateLifecycleRequest = false
    var lifecycleFailure: Throwable? = null
    var lifecycleStatus = 0
    var lifecycleReason = 0
    var enrollmentTuple = longArrayOf(3, 1, 1, 6, 7)
    var bridgeFailure: Throwable? = null
    var receiptMutation: Long? = null
    var receiptOverride: Pair<Long, Long>? = null
    var infoStatus = 0
    var infoReason = 0
    var copyStatus = 0
    var copyReason = 0
    var returnStatus: Int? = null
    var failedPayloadOffset: Long? = null
    var mutateRequest = false
    var lastRequest: MemorySegment? = null
    var copyRequest: ByteArray? = null
    var matchCalls = 0
    var matchStatus = 0
    var matchReturnStatus: Int? = null
    var matchVersionOverride: Int? = null
    var matchSizeOverride: Int? = null
    var matchReservedOverride: Int? = null
    var mutateMatchRequest = false
    var matchFailure: Throwable? = null
    var matchRequestBytes: ByteArray? = null
    var lastMatchOutput: MemorySegment? = null
    val requests = mutableListOf<ByteArray>()
    val infoRecord = ByteArray(64).also { bytes ->
        val segment = MemorySegment.ofArray(bytes)
        for ((offset, value) in listOf(0L to 1, 4L to 64, 32L to 41, 36L to 1, 40L to 256, 44L to 512, 48L to 4096, 52L to 128, 56L to 3)) segment.set(JAVA_INT.withByteAlignment(1), offset, value)
        segment.set(JAVA_LONG.withByteAlignment(1), 16, -1)
        segment.set(JAVA_LONG.withByteAlignment(1), 24, Long.MIN_VALUE)
    }
    var lastOutput: MemorySegment? = null
    val record = ByteArray(2152).also { bytes ->
        val segment = MemorySegment.ofArray(bytes)
        for ((offset, value) in listOf(0L to 1, 4L to 2152, 88L to 41, 92L to 42, 96L to 1, 100L to 1)) segment.set(JAVA_INT.withByteAlignment(1), offset, value)
        for ((offset, value) in listOf(
                16L to -1L,
                24L to Long.MIN_VALUE,
                32L to 2L,
                40L to 4L,
                48L to 5L,
                56L to 3L,
                64L to 8L,
                80L to 9L,
                104L to 7L,
                112L to -1L,
            )) {
            segment.set(JAVA_LONG.withByteAlignment(1), offset, value)
        }
    }

    fun info(
        out: MemorySegment,
        bytes: Int,
    ): Int {
        assertEquals(64, bytes)
        if (infoStatus == 0) {
            MemorySegment.copy(MemorySegment.ofArray(infoRecord), 0, out, 0, 64)
        } else {
            out.fill(0)
            out.set(JAVA_INT, 0, 1)
            out.set(JAVA_INT, 4, 64)
        }
        out.set(JAVA_INT, 8, infoStatus)
        out.set(JAVA_INT, 12, infoReason)
        return infoStatus
    }

    fun copy(
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int {
        assertEquals(88, requestBytes)
        assertEquals(2152, outBytes)
        assertEquals(0, request.get(JAVA_INT, 8))
        lastOutput = out
        lastRequest = request
        copyRequest = request.toArray(JAVA_BYTE)
        if (mutateRequest) request.set(JAVA_INT, 12, 1)
        if (copyStatus == 0) {
            MemorySegment.copy(MemorySegment.ofArray(record), 0, out, 0, 2152)
        } else {
            out.fill(0)
            out.set(JAVA_INT, 0, 1)
            out.set(JAVA_INT, 4, 2152)
            failedPayloadOffset?.let { out.set(JAVA_BYTE, it, 1) }
        }
        if (copyStatus != 0 || copyReason != 0) {
            out.set(JAVA_INT, 8, copyStatus)
            out.set(JAVA_INT, 12, copyReason)
        }
        return returnStatus ?: copyStatus
    }

    fun lifecycle(
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int {
        assertEquals(88, requestBytes)
        assertEquals(88, outBytes)
        val op = request.get(JAVA_INT, 8)
        operations.add(op)
        if (op == 3) registerBarrier?.await(5, java.util.concurrent.TimeUnit.SECONDS)
        lifecycleFailure?.let { throw it }
        synchronized(requests) { requests.add(request.toArray(JAVA_BYTE)) }
        out.fill(0)
        out.set(JAVA_INT, 0, 1)
        out.set(JAVA_INT, 4, 88)
        out.set(JAVA_INT, 8, lifecycleStatus)
        out.set(JAVA_INT, 12, lifecycleReason)
        if (lifecycleStatus == 0) {
            // Literal oracle records, deliberately independent of request encoding.
            out.set(JAVA_LONG, 16, -1)
            out.set(JAVA_LONG, 24, Long.MIN_VALUE)
            out.set(JAVA_LONG, 32, 2)
            out.set(JAVA_INT, 72, 41)
            if (op in listOf(3, 4, 5, 7)) out.set(JAVA_LONG, 40, 4)
            if (op in listOf(4, 5)) out.set(JAVA_LONG, 48, 5)
            if (op in listOf(2, 3, 4, 5, 7)) out.set(JAVA_LONG, 56, 3)
            if (op in listOf(3, 4, 5, 7)) out.set(JAVA_INT, 76, 42)
            if (op in listOf(1, 2, 3, 7)) {
                out.set(JAVA_INT, 80, 1)
                out.set(JAVA_INT, 84, 1)
            }
        }
        receiptMutation?.let { offset ->
            if ((op == 1 && offset == 32L) || (op == 3 && offset == 40L) || (op == 4 && offset == 48L)) {
                out.set(JAVA_LONG, offset, 0)
            } else {
                out.set(JAVA_INT, offset, out.get(JAVA_INT, offset) xor 1)
            }
        }
        receiptOverride?.let { (offset, value) -> out.set(JAVA_LONG, offset, value) }
        if (mutateLifecycleRequest && op == 3) request.set(JAVA_INT, 12, 1)
        return lifecycleStatus
    }

    fun matchArguments(
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int {
        assertEquals(160, requestBytes)
        assertEquals(16, outBytes)
        matchCalls++
        lastMatchOutput = out
        matchRequestBytes = request.toArray(JAVA_BYTE)
        matchFailure?.let { throw it }
        if (mutateMatchRequest) request.set(JAVA_INT, 12, 1)
        out.fill(0)
        out.set(JAVA_INT, 0, matchVersionOverride ?: 1)
        out.set(JAVA_INT, 4, matchSizeOverride ?: 16)
        out.set(JAVA_INT, 8, matchStatus)
        out.set(JAVA_INT, 12, matchReservedOverride ?: 0)
        return matchReturnStatus ?: matchStatus
    }
}
