package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.ContainmentViolationDetector
import dev.mazewall.enforcer.api.ContainmentViolationEvidence
import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.ffi.NativeConstants
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.io.IOException
import java.net.ConnectException
import java.net.SocketException
import java.nio.file.AccessDeniedException
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ContainmentViolationDetectorTest {
    data class ViolationCase(
        val exception: Throwable,
        val expectedViolation: Boolean,
        val expectedKernelObserved: Boolean,
        val description: String,
    )

    companion object {
        @JvmStatic
        fun violationCases() =
            listOf(
                ViolationCase(IOException("Operation not permitted"), true, false, "unobserved IOException with EPERM"),
                ViolationCase(IOException("Permission denied"), true, false, "unobserved IOException with Permission denied"),
                ViolationCase(SocketException("Permission denied"), true, false, "unobserved SocketException with Permission denied"),
                ViolationCase(AccessDeniedException("/some/path"), true, false, "unobserved AccessDeniedException"),
                ViolationCase(
                    IOException("Cannot run program \"/bin/sh\": IOException: error=1, Operation not permitted"),
                    true,
                    false,
                    "unobserved JVM exec EPERM",
                ),
                ViolationCase(ConnectException("Permission denied"), true, false, "unobserved ConnectException with Permission denied"),
                ViolationCase(IOException(null as String?), false, false, "IOException with null message"),
                ViolationCase(IOException("Connection reset by peer"), false, false, "Unrelated IOException"),
                ViolationCase(IllegalArgumentException("bad argument"), false, false, "Unrelated RuntimeException"),
                ViolationCase(
                    IllegalArgumentException("error=22, bad argument"),
                    false,
                    false,
                    "EINVAL (22) must NOT trigger violation detection",
                ),
                ViolationCase(
                    RuntimeException("Access denied by application rule"),
                    false,
                    false,
                    "Non-IO exception with 'denied'",
                ),
                ViolationCase(
                    IOException("Authentication denied by endpoint"),
                    false,
                    false,
                    "IOException with unrelated 'denied'",
                ),
            )
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("violationCases")
    fun `test violation detection`(case: ViolationCase) {
        assertEquals(case.expectedViolation, ContainmentViolationDetector.isViolation(case.exception), case.description)
        assertEquals(case.expectedKernelObserved, ContainmentViolationDetector.isKernelObservedViolation(case.exception), case.description)
    }

    @Test
    fun `IOException with errno 1 deep in cause chain is detected`() {
        val root = IOException("Operation not permitted")
        val mid = RuntimeException("wrapper", root)
        val top = IllegalStateException("top", mid)
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(top)?.evidence)
        assertTrue(ContainmentViolationDetector.isViolation(top))
        assertFalse(ContainmentViolationDetector.isKernelObservedViolation(top))
    }

    @Test
    fun `suppressed exception with EPERM is detected`() {
        val primary = RuntimeException("task failed")
        val suppressed = IOException("Operation not permitted")
        primary.addSuppressed(suppressed)
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(primary)?.evidence)
    }

    @Test
    fun `findViolationCause returns root EPERM from cause chain`() {
        val root = IOException("Operation not permitted")
        val mid = RuntimeException("wrapper", root)
        val top = IllegalStateException("top", mid)
        val found = ContainmentViolationDetector.findViolationCause(top)
        assertTrue(found === root, "Expected the root IOException, got $found")
    }

    @Test
    fun `findViolationCause finds suppressed violation`() {
        val primary = RuntimeException("task failed")
        val suppressed = SocketException("Permission denied")
        primary.addSuppressed(suppressed)
        val found = ContainmentViolationDetector.findViolationCause(primary)
        assertTrue(found === suppressed, "Expected the suppressed SocketException, got $found")
    }

    @Test
    fun `findViolationCause finds violation in cause of suppressed exception`() {
        val primary = RuntimeException("task failed")
        val violation = IOException("Operation not permitted")
        val suppressedWrapper = RuntimeException("suppressed wrapper", violation)
        primary.addSuppressed(suppressedWrapper)
        val found = ContainmentViolationDetector.findViolationCause(primary)
        assertTrue(found === violation, "Expected the nested IOException, got $found")
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(primary)?.evidence)
    }

    class CyclicCauseException(
        val nextProvider: () -> Throwable?,
    ) : RuntimeException("Cyclic Cause") {
        override val cause: Throwable?
            get() = nextProvider()
    }

    @Test
    fun `isViolation handles circular references in cause chain`() {
        var next: Throwable? = null
        val t1 = CyclicCauseException { next }
        val t2 = CyclicCauseException { t1 }
        next = t2

        assertFalse(ContainmentViolationDetector.isViolation(t1))

        val violation = IOException("Operation not permitted")
        val t3 = CyclicCauseException { violation }
        next = t3
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(t1)?.evidence)
    }

    @Test
    fun `isViolation handles mixed cause and suppressed cycles gracefully`() {
        var next: Throwable? = null
        val t1 = CyclicCauseException { next }
        val t2 = RuntimeException("t2")
        next = t2

        t2.addSuppressed(t1)

        assertFalse(ContainmentViolationDetector.isViolation(t1))

        val violation = IOException("Operation not permitted")
        t2.addSuppressed(violation)
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(t1)?.evidence)
        val found = ContainmentViolationDetector.findViolationCause(t1)
        assertTrue(found === violation)
    }

    @Test
    fun `structured violation matches even with null message and no defaults`() {
        val detector =
            ContainmentViolationDetector
                .builder()
                .useDefaults(false)
                .loadServices(false)
                .build()
        val v =
            ContainmentViolationException(
                message = "denied",
                errno = NativeConstants.EPERM,
                syscallNr = 42,
                evidence = ContainmentViolationEvidence.KERNEL_OBSERVED,
            )
        assertTrue(detector.isViolation(v))
        assertTrue(detector.isKernelObservedViolation(v))
        assertEquals(NativeConstants.EPERM, v.errno)
        assertEquals("EPERM", v.errnoName)
        assertEquals(42, v.syscallNr)
    }

    @Test
    fun `generic permission failures are not kernel observed containment violations`() {
        assertFalse(ContainmentViolationDetector.isKernelObservedViolation(AccessDeniedException("/user-owned-file")))
        assertFalse(ContainmentViolationDetector.isKernelObservedViolation(IOException("error=13, Permission denied")))
        assertFalse(ContainmentViolationDetector.isKernelObservedViolation(IOException("Cannot run program \"missing-tool\"")))
        assertFalse(ContainmentViolationDetector.isViolation(IllegalArgumentException("error=22, bad argument")))
    }

    @Test
    fun `structured violation wins over an outer heuristic match`() {
        val structured =
            ContainmentViolationException(
                message = "kernel denial",
                errno = NativeConstants.EPERM,
                syscallNr = 59,
                evidence = ContainmentViolationEvidence.KERNEL_OBSERVED,
            )
        val outer = IOException("Permission denied", structured)

        assertTrue(ContainmentViolationDetector.findViolationCause(outer) === structured)
    }

    @Test
    fun `diagnose handles nested exceptions with error code`() {
        val root = IOException("something went wrong (error=1)")
        val nested = RuntimeException("wrapper", root)
        val deeplyNested = RuntimeException("outer", nested)
        assertTrue(ContainmentViolationDetector.diagnose(deeplyNested) != null)
    }

    @Test
    fun `diagnose handles suppressed exceptions with error code`() {
        val root = IOException("failed (error: 13)")
        val main = RuntimeException("main")
        main.addSuppressed(root)
        assertTrue(ContainmentViolationDetector.diagnose(main) != null)
    }

    @Test
    fun `ENOSYS is inferred as containment failure only when supervisor daemon is defunct`() {
        val aliveDetector =
            ContainmentViolationDetector
                .builder()
                .useDefaults(true)
                .loadServices(false)
                .supervisorDefunctCheck { false }
                .build()
        val defunctDetector =
            ContainmentViolationDetector
                .builder()
                .useDefaults(true)
                .loadServices(false)
                .supervisorDefunctCheck { true }
                .build()
        val enosysPhrase = IOException("Function not implemented")
        val enosysErrno = IOException("syscall failed: errno=38")
        assertNull(aliveDetector.diagnose(enosysPhrase))
        assertNull(aliveDetector.diagnose(enosysErrno))
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, defunctDetector.diagnose(enosysPhrase)?.evidence)
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, defunctDetector.diagnose(enosysErrno)?.evidence)
    }
}
