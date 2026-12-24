package io.mazewall.enforcer

import io.mazewall.enforcer.api.ContainmentViolationEvidence
import io.mazewall.enforcer.api.ContainmentViolationException
import io.mazewall.platform.MazewallException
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
                evidence = ContainmentViolationEvidence.OBSERVED_POLICY_DENIAL,
            )
        val caught =
            assertFailsWith<MazewallException> {
                throw thrown
            }
        val violation = assertIs<ContainmentViolationException>(caught)
        assertEquals("contained", violation.message)
        assertIs<IllegalStateException>(violation.cause)
        assertEquals(1, violation.errno)
        assertEquals(59, violation.syscallNr)
        assertEquals(ContainmentViolationEvidence.OBSERVED_POLICY_DENIAL, violation.evidence)
    }
}
