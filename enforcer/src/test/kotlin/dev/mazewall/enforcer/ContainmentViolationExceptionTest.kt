package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.ContainmentViolationDetector
import dev.mazewall.enforcer.api.ContainmentViolationEvidence
import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

class ContainmentViolationExceptionTest {
    @Test
    fun `API exception extends MazewallException and preserves structured fields`() {
        val thrown =
            ContainmentViolationException(
                message = "contained",
                cause = IllegalStateException("cause"),
                errno = 1,
                syscallNr = 59,
                evidence = ContainmentViolationEvidence.KERNEL_OBSERVED,
                arch = Arch.AMD64,
                syscall = Syscall.EXECVE,
            )
        val caught =
            assertFailsWith<MazewallException> {
                throw thrown
            }
        val violation = assertIs<ContainmentViolationException>(caught)
        assertEquals("contained", violation.message)
        assertIs<IllegalStateException>(violation.cause)
        assertEquals(1, violation.errno)
        assertEquals("EPERM", violation.errnoName)
        assertEquals(59, violation.syscallNr)
        assertEquals(Syscall.EXECVE, violation.syscall)
        assertEquals(Arch.AMD64, violation.arch)
        assertEquals(ContainmentViolationEvidence.KERNEL_OBSERVED, violation.evidence)
    }

    @Test
    fun `default detector classifies structured violation as kernel observed`() {
        val violation = ContainmentViolationException("denied", errno = 13)
        assertEquals(ContainmentViolationEvidence.KERNEL_OBSERVED, violation.evidence)
        assertEquals("EACCES", violation.errnoName)
        assertEquals(true, ContainmentViolationDetector.isViolation(violation))
        assertEquals(true, ContainmentViolationDetector.isKernelObservedViolation(violation))
    }
}
