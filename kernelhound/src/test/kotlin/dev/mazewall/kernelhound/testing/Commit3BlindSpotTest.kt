@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.api.BarrierTimeoutDiagnostics
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.kernelhound.internal.testing.BlindSpotRules
import dev.mazewall.kernelhound.internal.testing.MmapDisposition
import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class Commit3BlindSpotTest {
    private fun violation(rule: ViolationRule) =
        KernelViolation(
            rule = rule,
            syscallName = "test",
            syscallNumber = 1,
            thread = ViolationThread(1, 1L, "t1", false),
            timing = ViolationTiming(0.0, false),
            fdMetadata = null,
            detail = "detail",
            stackTrace = emptyList(),
        )

    @Test
    fun `BlindSpotRules classifies exempt vs unobservable mmap paths`() {
        val protRead = 0x1
        val protWrite = 0x2
        val protExec = 0x4
        val mapShared = 0x1
        val mapPrivate = 0x2
        val mapAnon = 0x20
        val javaHome = System.getProperty("java.home")

        assertTrue(BlindSpotRules.isExemptMmap("/data/app.db", mapPrivate or mapAnon, protRead))
        assertFalse(BlindSpotRules.isExemptMmap("/data/app.so", mapPrivate, protRead or protExec))
        assertTrue(BlindSpotRules.classifyMmap("/data/app.so", mapPrivate, protRead or protExec) is MmapDisposition.ForbiddenExecutable)
        assertTrue(BlindSpotRules.classifyMmap("/tmp/evil.bin", mapPrivate, protRead or protExec) is MmapDisposition.ForbiddenExecutable)
        assertTrue(BlindSpotRules.classifyMmap("$javaHome/lib/modules", mapPrivate, protRead or protExec) == MmapDisposition.Exempt)
        assertTrue(BlindSpotRules.isExemptMmap("/tmp/hsperfdata_user/123", mapShared, protRead or protWrite))
        assertTrue(BlindSpotRules.isExemptMmap("$javaHome/lib/modules", mapPrivate, protRead))
        assertTrue(BlindSpotRules.isExemptMmap("/etc/ld.so.cache", mapPrivate, protRead))
        assertTrue(BlindSpotRules.isExemptMmap("/usr/lib/x86_64-linux-gnu/libc.so.6", mapPrivate, protRead))
        assertFalse(BlindSpotRules.isExemptMmap("/data/app.so", mapPrivate, protRead))
        assertTrue(BlindSpotRules.isExemptMmap("/usr/lib/locale/locale-archive", mapPrivate, protRead))
        assertTrue(BlindSpotRules.isExemptMmap("/usr/share/zoneinfo/UTC", mapPrivate, protRead))

        assertFalse(BlindSpotRules.isExemptMmap("/data/app.db", mapShared, protRead or protWrite))
        assertFalse(BlindSpotRules.isExemptMmap("$javaHome/lib/modules", mapShared, protRead or protWrite))
        assertFalse(BlindSpotRules.isExemptMmap("/data/app.so", mapShared, protWrite or protExec))
        assertFalse(BlindSpotRules.isExemptMmap("/data/app.so", mapShared, protRead or protWrite or protExec))
        assertFalse(BlindSpotRules.isExemptMmap("$javaHome/lib/modules", mapShared, protRead or protWrite or protExec))
        assertTrue(BlindSpotRules.isExemptMmap("/data/jit-code", mapPrivate or mapAnon, protRead or protWrite or protExec))
        assertTrue(BlindSpotRules.isExemptMmap("/tmp/hsperfdata_user/123", mapShared, protRead or protWrite or protExec))
        assertFalse(BlindSpotRules.isExemptMmap("/data/app.db", mapPrivate, protRead))
        assertFalse(BlindSpotRules.isExemptMmap(null, mapPrivate, protRead))

        assertFalse(BlindSpotRules.isExemptMmap("anon_inode:[io_uring]", mapShared, protRead or protWrite, allowIoUring = false))
        assertTrue(BlindSpotRules.isExemptMmap("anon_inode:[io_uring]", mapShared, protRead or protWrite, allowIoUring = true))
        assertFalse(BlindSpotRules.isExemptMmap("/data/app.db", mapShared, protRead or protWrite, allowIoUring = true))
        assertFalse(BlindSpotRules.isExemptMmap("/data/app.db", mapPrivate, protRead, allowIoUring = true))

        assertFalse(BlindSpotRules.isExemptMmap("/tmp/app.so.json", mapPrivate, protRead))
        assertFalse(BlindSpotRules.isExemptMmap("/opt/dir.so.1/secret.dat", mapPrivate, protRead))
        assertFalse(BlindSpotRules.isExemptMmap("/usr/lib/../tmp/libfoo.so", mapPrivate, protRead))

        assertTrue(BlindSpotRules.isExecutableFileBackedMmap(mapPrivate, protExec))
        assertTrue(BlindSpotRules.isExecutableFileBackedMmap(mapShared, protRead or protExec))
        assertFalse(BlindSpotRules.isExecutableFileBackedMmap(mapPrivate or mapAnon, protRead or protExec))
        assertFalse(BlindSpotRules.isExecutableFileBackedMmap(mapPrivate, protRead or protWrite))
        assertFalse(BlindSpotRules.isExecutableFileBackedMmap(mapShared, protRead))
    }

    @Test
    fun `BlindSpotRules detects io_uring submission syscalls and skips wait-only enter`() {
        assertTrue(BlindSpotRules.isIoUringSubmission(Syscall.IO_URING_SETUP, longArrayOf(8L, 0L)))
        assertTrue(BlindSpotRules.isIoUringSubmission(Syscall.IO_URING_ENTER, longArrayOf(3L, 1L, 0L, 0L)))
        assertTrue(BlindSpotRules.isIoUringSubmission(Syscall.IO_URING_ENTER, longArrayOf(3L, 0L, 0L, 0x2L)))
        assertFalse(BlindSpotRules.isIoUringSubmission(Syscall.IO_URING_ENTER, longArrayOf(3L, 0L, 1L, 0L)))
        assertFalse(BlindSpotRules.isIoUringSubmission(Syscall.IO_URING_REGISTER, longArrayOf(3L, 0L)))
        assertEquals(4, BlindSpotRules.fdArgFor(Syscall.MMAP, longArrayOf(0L, 4096L, 1L, 2L, 4L, 0L)))
        assertEquals(7, BlindSpotRules.fdArgFor(Syscall.READ, longArrayOf(7L, 0L, 16L)))
    }

    @Test
    fun `Tooling line appears only on the four real observability ceilings`() {
        val withTooling =
            setOf(
                ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD,
                ViolationRule.FUTEX_CONTENTION_BUDGET_EXCEEDED,
                ViolationRule.UNOBSERVABLE_IO_URING_BYPASS,
                ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP,
            )
        for (rule in ViolationRule.entries) {
            val report = ViolationDiagnostics.formatViolationReport(violation(rule))
            if (rule in withTooling) {
                assertTrue(report.contains("  Tooling: "), "Expected Tooling line for $rule:\n$report")
            } else {
                assertFalse(report.contains("  Tooling: "), "Unexpected Tooling line for $rule:\n$report")
            }
        }
    }

    @Test
    fun `Barrier timeout diagnosis prioritizes io_uring then zero syscalls Lincheck`() {
        val ioUringMsg =
            ViolationDiagnostics.formatBarrierTimeoutMessage(
                arrived = 0,
                expected = 2,
                tlsDetected = false,
                diagnostics = BarrierTimeoutDiagnostics(elapsedMillis = 100L, ioUringSubmissionsObserved = 2, observedCandidateSyscalls = 0),
            )
        assertTrue(ioUringMsg.contains("io_uring submission syscall(s)"), ioUringMsg)

        val zeroMsg =
            ViolationDiagnostics.formatBarrierTimeoutMessage(
                arrived = 0,
                expected = 2,
                tlsDetected = false,
                diagnostics = BarrierTimeoutDiagnostics(elapsedMillis = 100L, ioUringSubmissionsObserved = 0, observedCandidateSyscalls = 0),
            )
        assertTrue(zeroMsg.contains("Lincheck"), zeroMsg)
    }
}
