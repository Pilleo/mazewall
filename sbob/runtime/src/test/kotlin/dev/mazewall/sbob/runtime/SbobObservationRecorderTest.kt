package dev.mazewall.sbob.runtime

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

class SbobObservationRecorderTest {
    @Test
    fun `deduplicates bounds and formats deterministic JSON and text reports`() {
        val recorder = SbobObservationRecorder(maxEntriesPerCategory = 2)
        assertTrue(recorder.isEmpty())

        recorder.recordMissingClass("com/acme/LateClass")
        recorder.recordMissingClass("com/acme/LateClass")
        recorder.recordMissingClass("com/acme/AlphaClass")
        recorder.recordMissingClass("com/acme/DroppedOverflow")
        recorder.recordMissingProxyTuple(listOf("com.acme.B", "com.acme.A"))
        recorder.recordMissingProxyTuple(listOf("com/acme/A", "com/acme/B"))
        recorder.recordUnauthorizedHiddenClass("com/acme/Loader", "com/acme/Host", "bad \"host\"\nline")
        recorder.recordBytecodeViolation("redefinition attempt")
        recorder.recordDeniedNativeLibrary("/tmp/libfoo.so", "abc123", steadyState = true, reason = "denied")
        recorder.recordDeniedNativeLibrary("/tmp/libfoo.so", "abc123", steadyState = true, reason = "duplicate")

        assertFalse(recorder.isEmpty())
        assertEquals(listOf("com/acme/AlphaClass", "com/acme/LateClass"), recorder.missingClasses())
        assertEquals(listOf(listOf("com/acme/A", "com/acme/B")), recorder.missingProxyTuples())
        assertEquals(1, recorder.unauthorizedHiddenClasses().size)
        assertEquals(1, recorder.otherBytecodeViolations().size)
        assertEquals(1, recorder.deniedNativeLibraries().size)
        assertEquals(6, recorder.totalFindings())

        val text = recorder.toTextSummary()
        assertTrue(text.contains("STAGING ONLY"))
        assertTrue(text.contains("com/acme/AlphaClass"))
        assertTrue(text.contains("/tmp/libfoo.so"))

        val json = recorder.toReportJson()
        assertTrue(json.contains("\"mode\": \"observe\""))
        assertTrue(json.contains("\"type\": \"com.acme.AlphaClass\""))
        assertTrue(json.contains("\"interfaces\": [\"com.acme.A\", \"com.acme.B\"]"))
        assertTrue(json.contains("\\\"host\\\"\\nline"))
        assertTrue(json.contains("\"steadyState\": true"))
        assertEquals(json, recorder.toReportJson())
    }

    @Test
    fun `native guard evaluator records violations in observe mode without throwing while strict mode still throws`(
        @TempDir tmp: Path,
    ) {
        val libFile = tmp.resolve("libprobe.so")
        Files.write(libFile, "fake-so-bytes".toByteArray(StandardCharsets.UTF_8))
        val policy =
            NativeLibraryGuardPolicy(
                allowedSha256 = emptySet(),
                denyAtStartup = false,
                denyAfterStageK1 = true,
            )

        val strictEval = NativeLibraryGuardEvaluator(policy = policy, stagingRootParent = tmp.resolve("strict-stage"))
        assertThrows<SecurityException> { strictEval.verifyAndStagePath(libFile.toString()) }

        val recorder = SbobObservationRecorder()
        val observeEval =
            NativeLibraryGuardEvaluator(
                policy = policy,
                stagingRootParent = tmp.resolve("observe-stage"),
                observeRecorder = recorder,
            )
        assertEquals(libFile.toString(), observeEval.verifyAndStagePath(libFile.toString()))
        observeEval.markSteadyState()
        assertEquals(libFile.toString(), observeEval.verifyAndStagePath(libFile.toString()))
        assertEquals("untrusted", observeEval.verifyLibraryName("untrusted"))

        val recorded = recorder.deniedNativeLibraries()
        assertEquals(3, recorded.size)
        assertTrue(recorded.any { it.target == libFile.toString() && !it.steadyState && it.sha256 != null })
        assertTrue(recorded.any { it.target == libFile.toString() && it.steadyState })
        assertTrue(recorded.any { it.target == "untrusted" && it.sha256 == null })
    }
}
