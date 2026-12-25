package io.mazewall.profiler.jvmtiebpf.stress

import io.mazewall.profiler.jvmtiebpf.attribution.InvocationDefinition
import io.mazewall.profiler.jvmtiebpf.attribution.InvocationId
import io.mazewall.profiler.jvmtiebpf.attribution.StackTraceId
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class TierECaptureYieldTest {
    @Test
    fun `decodes bounded terminal capture yield records`() {
        val file = Files.createTempFile("tier-e-capture-yield", ".mzcy")
        try {
            Files.write(
                file,
                TierECaptureYield.encodeForTest(
                    0x4d5a,
                    listOf(
                        TierECaptureYield.Record(1, 1, TierECaptureYield.Outcome.CAPTURED),
                        TierECaptureYield.Record(2, 12, TierECaptureYield.Outcome.CAPTURE_FAILED),
                    ),
                ),
            )
            val report = TierECaptureYield.read(file)
            assertEquals(0x4d5a, report.sessionTag)
            assertEquals(2, report.records.size)
            assertEquals(1, report.captured)
            assertEquals(1, report.captureFailed)
        } finally {
            Files.deleteIfExists(file)
        }
    }

    @Test
    fun `rejects a record count that exceeds the bounded file length`() {
        val file = Files.createTempFile("tier-e-capture-yield", ".mzcy")
        try {
            val bytes = TierECaptureYield.encodeForTest(1, emptyList())
            bytes[16] = 1
            Files.write(file, bytes)
            assertFailsWith<IllegalArgumentException> { TierECaptureYield.read(file) }
        } finally {
            Files.deleteIfExists(file)
        }
    }

    @Test
    fun `joins each yield record with its exact invocation identity`() {
        val join = TierECaptureYield.join(
            TierECaptureYield.Report(1, listOf(TierECaptureYield.Record(10, 1, TierECaptureYield.Outcome.CAPTURED), TierECaptureYield.Record(11, 1, TierECaptureYield.Outcome.ADMISSION_FAILED))),
            listOf(InvocationDefinition(InvocationId(10), null, StackTraceId(1))),
        )
        assertEquals(1, join.exactJoined)
        assertEquals(1, join.missingDefinition)
        assertEquals(0, join.outcomeMismatch)
        assertEquals(1, join.bindings.getValue(1).exactJoined)
    }

    @Test
    fun `counts useful captures by their exact resolved invocation identity`() {
        val join = TierECaptureYield.join(
            TierECaptureYield.Report(
                1,
                listOf(
                    TierECaptureYield.Record(10, 1, TierECaptureYield.Outcome.CAPTURED),
                    TierECaptureYield.Record(11, 1, TierECaptureYield.Outcome.CAPTURED),
                    TierECaptureYield.Record(12, 1, TierECaptureYield.Outcome.CAPTURED),
                ),
            ),
            listOf(
                InvocationDefinition(InvocationId(10), null, StackTraceId(1)),
                InvocationDefinition(InvocationId(11), null, StackTraceId(1)),
                InvocationDefinition(InvocationId(12), null, StackTraceId(1)),
            ),
            listOf(InvocationId(10), InvocationId(10), InvocationId(12)),
        )

        val binding = join.bindings.getValue(1)
        assertEquals(2, binding.resolvedInvocations)
        assertEquals(3, binding.resolvedSyscalls)
        assertEquals(1, binding.capturedWithoutResolvedSyscall)
    }
}
