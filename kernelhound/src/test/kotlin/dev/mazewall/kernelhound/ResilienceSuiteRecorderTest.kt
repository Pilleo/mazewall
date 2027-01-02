@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.FaultInjectionArrival
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ThreadLeakPolicy
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.ObservationRecordDecision
import dev.mazewall.kernelhound.internal.testing.PendingFaultCandidate
import dev.mazewall.kernelhound.internal.testing.ResilienceRecorderMachine
import dev.mazewall.kernelhound.internal.testing.ResilienceRecorderPhase
import dev.mazewall.kernelhound.internal.testing.ResilienceSuiteRecorder
import dev.mazewall.kernelhound.internal.testing.StructuralRecordDecision
import dev.mazewall.kernelhound.internal.testing.SyscallFaultCoordinator
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.kernelhound.internal.testing.appendJsonString
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class ResilienceSuiteRecorderTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `createFromSystemProperty returns null when unset or blank`() {
        assertNull(ResilienceSuiteRecorder.createFromSystemProperty(basePath = null, pid = 42L))
        assertNull(ResilienceSuiteRecorder.createFromSystemProperty(basePath = "", pid = 42L))
        assertNull(ResilienceSuiteRecorder.createFromSystemProperty(basePath = "   \t ", pid = 42L))
        assertFalse(ResilienceSuiteRecorder.flushIfConfigured())
        val created = ResilienceSuiteRecorder.createFromSystemProperty(basePath = tempDir.resolve("prop").toString(), pid = 42L)
        assertNotNull(created)
        assertEquals(tempDir.resolve("prop-42.jsonl"), created!!.resolvedOutputPath)

        val disabled = ResilienceSuiteRecorder(outputPath = null, pid = 42L)
        assertNull(disabled.resolvedOutputPath)
        disabled.recordScopeOpen(1L, "s", forbidFdLeaks = true, forbidThreadLeaks = true)
        disabled.recordObservation(1L, sampleObs(notifId = 10L))
        disabled.recordFaultDelivered(1L, sampleArrival())
        disabled.recordViolation(1L, sampleViolation())
        disabled.recordScopeClose(1L, "s")
        assertFalse(disabled.flush())
    }

    @Test
    fun `ResilienceRecorderMachine covers full closed transition matrix`() {
        // Disabled
        assertFalse(ResilienceRecorderMachine.isTruncated(ResilienceRecorderPhase.Disabled))
        assertFalse(ResilienceRecorderMachine.canFlush(ResilienceRecorderPhase.Disabled))
        assertEquals(
            ObservationRecordDecision.Drop,
            ResilienceRecorderMachine.evaluateObservation(ResilienceRecorderPhase.Disabled, 0),
        )
        assertEquals(
            ResilienceRecorderPhase.Disabled,
            ResilienceRecorderMachine.nextPhaseAfterObservation(ResilienceRecorderPhase.Disabled, ObservationRecordDecision.Accept),
        )
        assertEquals(
            StructuralRecordDecision.Ignore,
            ResilienceRecorderMachine.evaluateStructuralRecord(ResilienceRecorderPhase.Disabled),
        )
        assertEquals(ResilienceRecorderPhase.Disabled, ResilienceRecorderMachine.flush(ResilienceRecorderPhase.Disabled))

        // Active
        assertFalse(ResilienceRecorderMachine.isTruncated(ResilienceRecorderPhase.Active))
        assertTrue(ResilienceRecorderMachine.canFlush(ResilienceRecorderPhase.Active))
        assertEquals(
            ObservationRecordDecision.Accept,
            ResilienceRecorderMachine.evaluateObservation(ResilienceRecorderPhase.Active, 0, maxObservations = 2),
        )
        assertEquals(
            ObservationRecordDecision.OverflowAndDrop,
            ResilienceRecorderMachine.evaluateObservation(ResilienceRecorderPhase.Active, 2, maxObservations = 2),
        )
        assertEquals(
            ResilienceRecorderPhase.Active,
            ResilienceRecorderMachine.nextPhaseAfterObservation(ResilienceRecorderPhase.Active, ObservationRecordDecision.Accept),
        )
        assertEquals(
            ResilienceRecorderPhase.Overflowed,
            ResilienceRecorderMachine.nextPhaseAfterObservation(ResilienceRecorderPhase.Active, ObservationRecordDecision.OverflowAndDrop),
        )
        assertEquals(
            ResilienceRecorderPhase.Overflowed,
            ResilienceRecorderMachine.nextPhaseAfterObservation(ResilienceRecorderPhase.Active, ObservationRecordDecision.Drop),
        )
        assertEquals(
            StructuralRecordDecision.Accept,
            ResilienceRecorderMachine.evaluateStructuralRecord(ResilienceRecorderPhase.Active),
        )
        assertEquals(ResilienceRecorderPhase.Flushed, ResilienceRecorderMachine.flush(ResilienceRecorderPhase.Active))

        // Overflowed
        assertTrue(ResilienceRecorderMachine.isTruncated(ResilienceRecorderPhase.Overflowed))
        assertTrue(ResilienceRecorderMachine.canFlush(ResilienceRecorderPhase.Overflowed))
        assertEquals(
            ObservationRecordDecision.Drop,
            ResilienceRecorderMachine.evaluateObservation(ResilienceRecorderPhase.Overflowed, 2, maxObservations = 2),
        )
        assertEquals(
            ResilienceRecorderPhase.Overflowed,
            ResilienceRecorderMachine.nextPhaseAfterObservation(ResilienceRecorderPhase.Overflowed, ObservationRecordDecision.Drop),
        )
        assertEquals(
            StructuralRecordDecision.Accept,
            ResilienceRecorderMachine.evaluateStructuralRecord(ResilienceRecorderPhase.Overflowed),
        )
        assertEquals(ResilienceRecorderPhase.Flushed, ResilienceRecorderMachine.flush(ResilienceRecorderPhase.Overflowed))

        // Flushed
        assertFalse(ResilienceRecorderMachine.isTruncated(ResilienceRecorderPhase.Flushed))
        assertFalse(ResilienceRecorderMachine.canFlush(ResilienceRecorderPhase.Flushed))
        assertEquals(
            ObservationRecordDecision.Drop,
            ResilienceRecorderMachine.evaluateObservation(ResilienceRecorderPhase.Flushed, 0),
        )
        assertEquals(
            ResilienceRecorderPhase.Flushed,
            ResilienceRecorderMachine.nextPhaseAfterObservation(ResilienceRecorderPhase.Flushed, ObservationRecordDecision.Accept),
        )
        assertEquals(
            StructuralRecordDecision.Ignore,
            ResilienceRecorderMachine.evaluateStructuralRecord(ResilienceRecorderPhase.Flushed),
        )
        assertEquals(ResilienceRecorderPhase.Flushed, ResilienceRecorderMachine.flush(ResilienceRecorderPhase.Flushed))

        assertThrows(IllegalArgumentException::class.java) {
            ResilienceSuiteRecorder.fromBasePath(tempDir.resolve("bad").toString(), pid = 1L, maxObservations = 0)
        }
    }

    @Test
    fun `TOCTOU abort and expiry drop pending observations while commit persists`() {
        val recorder = ResilienceSuiteRecorder.fromBasePath(tempDir.resolve("toctou").toString(), pid = 1001L)
        recorder.recordScopeOpen(7L, "toctou-scope", forbidFdLeaks = true, forbidThreadLeaks = false)

        assertFalse(recorder.hasPending(0L))
        assertFalse(recorder.hasPending(-1L))
        recorder.recordObservation(7L, sampleObs(notifId = 1L, path = "/tmp/stale"))
        assertTrue(recorder.hasPending(1L))
        recorder.onCommit(1L, valid = false)
        assertFalse(recorder.hasPending(1L))

        recorder.recordObservation(7L, sampleObs(notifId = 2L, path = "/tmp/fault-aborted"))
        recorder.onCommit(2L, valid = true, abortedByFault = true)

        recorder.recordObservation(7L, sampleObs(notifId = 3L, path = "/tmp/expired"))
        recorder.onInspectionExpired(3L)

        recorder.recordObservation(7L, sampleObs(notifId = 4L, path = "/tmp/committed", secondaryPath = "/tmp/dest"))
        recorder.onCommit(4L, valid = true, abortedByFault = false)

        recorder.recordScopeClose(7L, "toctou-scope")
        assertTrue(recorder.flush())

        val lines = readLines(recorder.resolvedOutputPath!!)
        assertEquals(4, lines.size)
        assertTrue(lines[0].contains("\"type\":\"scope_open\""))
        assertTrue(lines[0].contains("\"scopeName\":\"toctou-scope\""))
        assertTrue(lines[0].contains("\"forbidNativeThreadLeaks\":false"))
        assertTrue(lines[1].contains("\"syscall\":\"openat\""))
        assertTrue(lines[1].contains("\"path\":\"/tmp/committed\""))
        assertTrue(lines[1].contains("\"secondaryPath\":\"/tmp/dest\""))
        assertTrue(lines[1].contains("\"fdKind\":\"REGULAR_FILE_TEMP\""))
        assertTrue(lines[2].contains("\"type\":\"scope_close\""))
        assertTrue(lines[2].contains("\"scopeName\":\"toctou-scope\""))
        assertTrue(lines[3].contains("\"type\":\"session_end\""))
        assertTrue(lines[3].contains("\"pid\":1001"))
        assertFalse(lines.any { it.contains("/tmp/stale") })
        assertFalse(lines.any { it.contains("/tmp/fault-aborted") })
        assertFalse(lines.any { it.contains("/tmp/expired") })
    }

    @Test
    fun `overflow drops newest observations while preserving all structural records`() {
        val recorder =
            ResilienceSuiteRecorder.fromBasePath(
                basePath = tempDir.resolve("overflow").toString(),
                pid = 2002L,
                maxObservations = 2,
            )
        recorder.recordScopeOpen(9L, "overflow-scope", forbidFdLeaks = true, forbidThreadLeaks = true)
        recorder.recordObservation(9L, sampleObs(notifId = 0L, path = "/tmp/obs-1"))
        recorder.recordObservation(9L, sampleObs(notifId = 0L, path = "/tmp/obs-2"))
        // These 3 overflow and must be dropped
        recorder.recordObservation(9L, sampleObs(notifId = 0L, path = "/tmp/obs-3"))
        recorder.recordObservation(9L, sampleObs(notifId = 0L, path = "/tmp/obs-4"))
        recorder.recordObservation(9L, sampleObs(notifId = 0L, path = "/tmp/obs-5"))

        // Structural records emitted AFTER overflow must still be preserved
        recorder.recordFaultDelivered(9L, sampleArrival(target = "/tmp/target"))
        recorder.recordViolation(9L, sampleViolation(detail = "preserved after overflow"))
        recorder.recordScopeClose(9L, "overflow-scope")

        assertTrue(recorder.flush())
        val lines = readLines(recorder.resolvedOutputPath!!)
        assertEquals(7, lines.size)
        assertEquals(2, lines.count { it.contains("\"type\":\"observation\"") })
        assertTrue(lines.any { it.contains("/tmp/obs-1") })
        assertTrue(lines.any { it.contains("/tmp/obs-2") })
        assertFalse(lines.any { it.contains("/tmp/obs-3") })
        assertTrue(
            lines.any {
                it.contains("\"type\":\"fault_delivered\"") &&
                    it.contains("\"syscall\":\"openat\"") &&
                    it.contains("\"threadName\":\"worker\"") &&
                    it.contains("\"matchedFrame\":\"dev.mazewall.Foo.bar(Foo.kt:10)\"")
            },
        )
        assertTrue(
            lines.any {
                it.contains("\"type\":\"violation\"") &&
                    it.contains("\"rule\":\"FORBID_DISK_IO\"") &&
                    it.contains("\"syscall\":\"openat\"") &&
                    it.contains("preserved after overflow")
            },
        )
        assertTrue(lines.any { it.contains("\"type\":\"scope_close\"") })
        val sessionEnd = lines.last()
        assertTrue(sessionEnd.contains("\"type\":\"session_end\""))
        assertTrue(sessionEnd.contains("\"truncated\":true"))
        assertTrue(sessionEnd.contains("\"droppedObservationCount\":3"))
        assertTrue(lines.all { it.contains("\"schemaVersion\":1") && it.contains("\"policyEligibility\":false") })
    }

    @Test
    fun `concurrent writers stay thread safe and flush is single-shot idempotent`() {
        val recorder = ResilienceSuiteRecorder.fromBasePath(tempDir.resolve("concurrent").toString(), pid = 3003L)
        val threads = 4
        val perThread = 25
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        val done = CountDownLatch(threads)
        try {
            repeat(threads) { idx ->
                pool.submit {
                    start.await()
                    val scopeId = (idx + 1).toLong()
                    recorder.recordScopeOpen(scopeId, "worker-$idx", forbidFdLeaks = false, forbidThreadLeaks = false)
                    repeat(perThread) { i ->
                        recorder.recordObservation(scopeId, sampleObs(notifId = 0L, path = "/tmp/w$idx-$i"))
                    }
                    recorder.recordScopeClose(scopeId, "worker-$idx")
                    done.countDown()
                }
            }
            start.countDown()
            assertTrue(done.await(10, TimeUnit.SECONDS))
        } finally {
            pool.shutdownNow()
        }

        assertTrue(recorder.flush())
        assertFalse(recorder.flush())
        // Post-flush writes are ignored
        recorder.recordScopeOpen(999L, "after-flush", forbidFdLeaks = false, forbidThreadLeaks = false)
        recorder.recordObservation(999L, sampleObs(notifId = 0L, path = "/tmp/after-flush-obs"))
        assertFalse(recorder.flush())

        val lines = readLines(recorder.resolvedOutputPath!!)
        assertEquals(threads * perThread, lines.count { it.contains("\"type\":\"observation\"") })
        assertEquals(threads, lines.count { it.contains("\"type\":\"scope_open\"") })
        assertEquals(threads, lines.count { it.contains("\"type\":\"scope_close\"") })
        assertFalse(lines.any { it.contains("after-flush") })
        assertTrue(lines.last().contains("\"truncated\":false"))
        assertTrue(lines.last().contains("\"droppedObservationCount\":0"))
    }

    @Test
    fun `appendJsonString escapes quotes backslashes and control characters`() {
        val escaped =
            buildString {
                appendJsonString("a\"b\\c\b\u000C\n\r\t\u0001\u001Fok")
            }
        assertEquals("\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u001fok\"", escaped)
    }

    @Test
    fun `IoBoundaryEvaluator records scope lifecycle committed observations and violations`() {
        val recorder = ResilienceSuiteRecorder.fromBasePath(tempDir.resolve("evaluator").toString(), pid = 4004L)
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("eval-scope")
                .diskPolicy(DiskPolicy.Forbidden())
                .forbidFdLeaks(true)
                .threadLeakPolicy(ThreadLeakPolicy.forbidPlatform())
                .build()
        val evaluator = IoBoundaryEvaluator(spec = spec, scopeId = 55L, resilienceRecorder = recorder)
        recorder.recordScopeOpen(55L, spec.scopeName, spec.forbidFdLeaks, spec.threadLeakPolicy is ThreadLeakPolicy.Forbid)

        // Pending disk violation committed
        evaluator.evaluateSyscall(sampleObs(notifId = 10L, syscall = Syscall.OPENAT, path = "/tmp/bad-committed"))
        evaluator.onCommit(10L, valid = true, abortedByFault = false)

        // Pending disk violation aborted by TOCTOU (must not emit observation or violation)
        evaluator.evaluateSyscall(sampleObs(notifId = 11L, syscall = Syscall.OPENAT, path = "/tmp/bad-stale"))
        evaluator.onCommit(11L, valid = false)

        evaluator.finalizeScope(tcpBytesDelta = 0L, beforeDescriptors = emptySet(), afterDescriptors = emptySet())
        assertTrue(recorder.flush())

        val lines = readLines(recorder.resolvedOutputPath!!)
        assertTrue(
            lines.any {
                it.contains("\"type\":\"scope_open\"") &&
                    it.contains("\"scopeId\":55") &&
                    it.contains("\"forbidFdLeaks\":true") &&
                    it.contains("\"forbidThreadLeaks\":true") &&
                    it.contains("\"forbidNativeThreadLeaks\":false")
            },
        )
        assertTrue(lines.any { it.contains("\"type\":\"observation\"") && it.contains("/tmp/bad-committed") })
        assertTrue(lines.any { it.contains("\"type\":\"violation\"") && it.contains("/tmp/bad-committed") })
        assertFalse(lines.any { it.contains("/tmp/bad-stale") })
        assertTrue(lines.any { it.contains("\"type\":\"scope_close\"") && it.contains("\"scopeId\":55") })
    }

    @Test
    fun `SyscallFaultCoordinator emits fault_delivered strictly post-ID_VALID confirmation`() {
        val recorder = ResilienceSuiteRecorder.fromBasePath(tempDir.resolve("fault").toString(), pid = 5005L)
        val fault =
            SyscallFault
                .builder()
                .errno(FaultErrno.Standard.EIO)
                .matcher(SyscallMatcher.on(SyscallTarget.Open(), StackFrameFilter.Matching.of("dev.mazewall")))
                .maxInjections(3)
                .build()
        val coordinator = SyscallFaultCoordinator(fault = fault, scopeId = 77L, resilienceRecorder = recorder)

        // Reserved only (not yet confirmed) -> must NOT emit fault_delivered
        assertTrue(coordinator.tryReserveInjection(1L, sampleCandidate("pending-only")))
        // Invalid commit (CommitStale) -> must NOT emit fault_delivered
        coordinator.onCommit(1L, valid = false, abortedByFault = true)

        // Valid commit without abortedByFault (preempted/continue) -> must NOT emit fault_delivered
        assertTrue(coordinator.tryReserveInjection(2L, sampleCandidate("not-aborted")))
        coordinator.onCommit(2L, valid = true, abortedByFault = false)

        // Inspection expired -> must NOT emit fault_delivered
        assertTrue(coordinator.tryReserveInjection(3L, sampleCandidate("expired")))
        coordinator.onInspectionExpired(3L)

        // Valid + abortedByFault -> MUST emit fault_delivered
        assertTrue(coordinator.tryReserveInjection(4L, sampleCandidate("confirmed")))
        coordinator.onCommit(4L, valid = true, abortedByFault = true)

        assertTrue(recorder.flush())
        val lines = readLines(recorder.resolvedOutputPath!!)
        val delivered = lines.filter { it.contains("\"type\":\"fault_delivered\"") }
        assertEquals(1, delivered.size)
        assertTrue(delivered[0].contains("\"scopeId\":77"))
        assertTrue(delivered[0].contains("\"target\":\"confirmed\""))
        assertTrue(delivered[0].contains("\"errnoName\":\"EIO\""))
        assertTrue(delivered[0].contains("\"policyEligibility\":false"))
    }

    @Test
    fun `flush logs IOException and returns false without throwing`() {
        val dirAsFile = tempDir.resolve("existing-dir-9999.jsonl")
        Files.createDirectories(dirAsFile)
        val recorder = ResilienceSuiteRecorder(outputPath = dirAsFile, pid = 9999L)
        recorder.recordScopeOpen(1L, "io-fail", forbidFdLeaks = false, forbidThreadLeaks = false)
        assertFalse(recorder.flush())
    }

    @Test
    fun `shutdown hook flushes non-JUnit recorder idempotently once`() {
        val recorder = ResilienceSuiteRecorder.fromBasePath(tempDir.resolve("non-junit").toString(), pid = 6006L)
        recorder.recordScopeOpen(1L, "standalone", forbidFdLeaks = true, forbidThreadLeaks = false)
        recorder.recordObservation(1L, sampleObs(notifId = 0L, path = "/tmp/standalone"))
        recorder.recordScopeClose(1L, "standalone")

        val flag =
            java.util.concurrent.atomic
                .AtomicBoolean(false)
        val registeredHooks = mutableListOf<Thread>()
        assertTrue(ResilienceSuiteRecorder.registerShutdownHookIfActive(recorder, flag) { registeredHooks.add(it) })
        assertFalse(ResilienceSuiteRecorder.registerShutdownHookIfActive(recorder, flag) { registeredHooks.add(it) })
        assertEquals(1, registeredHooks.size)

        // Simulate JVM shutdown invoking the registered hook twice
        registeredHooks.single().run()
        registeredHooks.single().run()

        val outputPath = recorder.resolvedOutputPath!!
        assertTrue(Files.isRegularFile(outputPath))
        val lines = readLines(outputPath)
        assertEquals(4, lines.size)
        assertTrue(lines.any { it.contains("\"type\":\"observation\"") && it.contains("/tmp/standalone") })
    }

    @Test
    fun `observation records include bounded caller stackTrace frames`() {
        val recorder = ResilienceSuiteRecorder.fromBasePath(tempDir.resolve("frames").toString(), pid = 6007L)
        val appFrames =
            listOf(
                StackTraceElement("java.io.FileInputStream", "open0", "FileInputStream.java", -2),
                StackTraceElement("java.io.FileInputStream", "open", "FileInputStream.java", 185),
                StackTraceElement("java.io.FileInputStream", "<init>", "FileInputStream.java", 139),
                StackTraceElement("java.io.FileInputStream", "<init>", "FileInputStream.java", 109),
                StackTraceElement("jdk.internal.misc.InternalHelper", "skipMe", "InternalHelper.java", 10),
                StackTraceElement("dev.mazewall.kernelhound.internal.testing.Noise", "skipMe", "Noise.kt", 10),
                StackTraceElement("com.acme.Repo", "loadData", "Repo.java", 42),
            )
        val obs =
            IoSyscallObservation(
                syscall = Syscall.OPENAT,
                syscallNumber = 257,
                fdMeta = null,
                pathOperand = "/tmp/data",
                correlation =
                    TaskCorrelation(
                        scopeId = 1L,
                        isTaskActive = true,
                        logicalThreadId = 11L,
                        threadName = "main",
                        isVirtual = false,
                        osThreadName = "main",
                        stackTrace = appFrames,
                    ),
                offsetMillis = 1.0,
                afterScopeClose = false,
                isScopeAffiliated = true,
                eventMeta = IoEventMeta(tid = 101, notifId = 0L),
            )
        recorder.recordObservation(5L, obs)
        assertTrue(recorder.flush())

        val line = readLines(recorder.resolvedOutputPath!!).first()
        assertTrue(line.contains("\"stackTrace\":["))
        assertTrue(line.contains("\"className\":\"com.acme.Repo\""))
        assertTrue(line.contains("\"methodName\":\"loadData\""))
        assertTrue(line.contains("\"lineNumber\":42"))
        assertFalse(line.contains("jdk.internal.misc.InternalHelper"))
        assertFalse(line.contains("dev.mazewall.kernelhound.internal.testing.Noise"))
    }

    @Test
    fun `synthetic prewarm events with scopeId 0 tid 0 or suppressed scope are dropped`() {
        val recorder = ResilienceSuiteRecorder.fromBasePath(tempDir.resolve("prewarm").toString(), pid = 6008L)
        recorder.recordObservation(0L, sampleObs(notifId = 0L, path = "/tmp/synthetic").withTid(0))
        recorder.recordFaultDelivered(
            0L,
            FaultInjectionArrival(1, 0L, 0, "prewarm", false, "write", FaultErrno.Standard.EIO, null, null),
        )
        recorder.recordViolation(0L, sampleViolation("synthetic", tid = 0))
        ResilienceSuiteRecorder.withSuppressedRecording {
            recorder.recordObservation(10L, sampleObs(notifId = 0L, path = "/tmp/suppressed"))
            recorder.recordViolation(10L, sampleViolation("suppressed-violation"))
        }
        recorder.recordObservation(10L, sampleObs(notifId = 0L, path = "/tmp/real"))
        assertTrue(recorder.flush())

        val lines = readLines(recorder.resolvedOutputPath!!)
        assertEquals(2, lines.size) // real observation + session_end
        assertTrue(lines[0].contains("/tmp/real"))
        assertFalse(lines.dropLast(1).any { it.contains("synthetic") || it.contains("suppressed") || it.contains("prewarm") })
    }

    @Test
    fun `fromBasePath resolves trailing slash and existing directory to resilience-events-pid jsonl`() {
        val trailingSlashDir = tempDir.resolve("out-dir").toString() + "/"
        val trailingRecorder = ResilienceSuiteRecorder.fromBasePath(trailingSlashDir, pid = 7001L)
        assertEquals(tempDir.resolve("out-dir/resilience-events-7001.jsonl"), trailingRecorder.resolvedOutputPath)

        val existingDir = Files.createDirectories(tempDir.resolve("existing-out-dir"))
        val dirRecorder = ResilienceSuiteRecorder.fromBasePath(existingDir.toString(), pid = 7002L)
        assertEquals(existingDir.resolve("resilience-events-7002.jsonl"), dirRecorder.resolvedOutputPath)

        val prefixPath = tempDir.resolve("custom-prefix")
        val prefixRecorder = ResilienceSuiteRecorder.fromBasePath(prefixPath.toString(), pid = 7003L)
        assertEquals(tempDir.resolve("custom-prefix-7003.jsonl"), prefixRecorder.resolvedOutputPath)
    }

    @Test
    fun `dedupViolations suppresses repeated scope rule syscall path tuples and reports count in session_end`() {
        val dedupRecorder =
            ResilienceSuiteRecorder.fromBasePath(
                basePath = tempDir.resolve("dedup-on").toString(),
                pid = 8001L,
                dedupViolations = true,
            )
        dedupRecorder.recordViolation(10L, sampleViolation(detail = "first /a", path = "/tmp/a"))
        dedupRecorder.recordViolation(10L, sampleViolation(detail = "dup /a", path = "/tmp/a"))
        dedupRecorder.recordViolation(10L, sampleViolation(detail = "distinct path /b", path = "/tmp/b"))
        dedupRecorder.recordViolation(10L, sampleViolation(detail = "distinct rule", rule = ViolationRule.FORBID_DISK_WRITE, path = "/tmp/a"))
        dedupRecorder.recordViolation(11L, sampleViolation(detail = "distinct scope", path = "/tmp/a"))
        dedupRecorder.recordScopeClose(10L, "s10")
        dedupRecorder.recordScopeClose(10L, "s10") // duplicate scope_close must be idempotent
        assertTrue(dedupRecorder.flush())

        val dedupLines = readLines(dedupRecorder.resolvedOutputPath!!)
        assertEquals(4, dedupLines.count { it.contains("\"type\":\"violation\"") })
        assertEquals(1, dedupLines.count { it.contains("\"type\":\"scope_close\"") })
        assertTrue(dedupLines.last().contains("\"suppressedDuplicateViolationCount\":1"))

        val defaultRecorder =
            ResilienceSuiteRecorder.fromBasePath(
                basePath = tempDir.resolve("dedup-off").toString(),
                pid = 8002L,
                dedupViolations = false,
            )
        defaultRecorder.recordViolation(10L, sampleViolation(detail = "first /a", path = "/tmp/a"))
        defaultRecorder.recordViolation(10L, sampleViolation(detail = "dup /a", path = "/tmp/a"))
        assertTrue(defaultRecorder.flush())

        val defaultLines = readLines(defaultRecorder.resolvedOutputPath!!)
        assertEquals(2, defaultLines.count { it.contains("\"type\":\"violation\"") })
        assertTrue(defaultLines.last().contains("\"suppressedDuplicateViolationCount\":0"))
    }

    private fun IoSyscallObservation.withTid(tid: Int): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = syscallNumber,
            fdMeta = fdMeta,
            pathOperand = pathOperand,
            correlation = correlation,
            offsetMillis = offsetMillis,
            afterScopeClose = afterScopeClose,
            isScopeAffiliated = isScopeAffiliated,
            eventMeta = IoEventMeta(tid = tid, notifId = eventMeta.notifId, secondaryPathOperand = eventMeta.secondaryPathOperand),
        )

    private fun sampleViolation(
        detail: String = "forbidden",
        tid: Int = 101,
        rule: ViolationRule = ViolationRule.FORBID_DISK_IO,
        path: String? = null,
    ): KernelViolation =
        KernelViolation(
            rule = rule,
            syscallName = "openat",
            syscallNumber = 257,
            thread = ViolationThread(tid = tid, logicalThreadId = 11L, threadName = "worker", isVirtualThread = false),
            timing = ViolationTiming(offsetMillis = 1.0, afterScopeClose = false),
            fdMetadata =
                path?.let {
                    ObservedFdMetadata(
                        fd = 4,
                        kind = FdKind.REGULAR_FILE_TEMP,
                        nonBlocking = false,
                        path = it,
                        peer = null,
                        soCookie = 0L,
                        device = 0L,
                        inode = 0L,
                    )
                },
            detail = detail,
            stackTrace = emptyList(),
        )

    private fun readLines(path: Path): List<String> =
        Files.readAllLines(path).filter(String::isNotBlank).also {
            assertNotNull(it)
        }

    private fun sampleObs(
        notifId: Long,
        syscall: Syscall = Syscall.OPENAT,
        path: String? = "/tmp/file",
        secondaryPath: String? = null,
    ): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = 257,
            fdMeta =
                ObservedFdMetadata(
                    fd = 4,
                    kind = FdKind.REGULAR_FILE_TEMP,
                    nonBlocking = false,
                    path = path,
                    peer = null,
                    soCookie = 0L,
                    device = 0L,
                    inode = 0L,
                ),
            pathOperand = path,
            correlation =
                TaskCorrelation(
                    scopeId = 1L,
                    isTaskActive = true,
                    logicalThreadId = 11L,
                    threadName = "worker",
                    isVirtual = false,
                    osThreadName = "worker",
                    stackTrace = emptyList(),
                ),
            offsetMillis = 1.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta = IoEventMeta(tid = 101, notifId = notifId, secondaryPathOperand = secondaryPath),
        )

    private fun sampleArrival(target: String = "/tmp/target"): FaultInjectionArrival =
        FaultInjectionArrival(
            injectionIndex = 1,
            elapsedMillis = 2L,
            tid = 101,
            threadName = "worker",
            isVirtualThread = false,
            syscallName = "openat",
            errno = FaultErrno.Standard.EIO,
            target = target,
            matchedFrame = "dev.mazewall.Foo.bar(Foo.kt:10)",
        )

    private fun sampleCandidate(target: String): PendingFaultCandidate =
        PendingFaultCandidate(
            tid = 101,
            threadName = "worker",
            isVirtualThread = false,
            syscallName = "openat",
            target = target,
            matchedFrame = "dev.mazewall.Foo.bar(Foo.kt:10)",
        )
}
