package dev.mazewall.ffi.enforcer.networking

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class SupervisorInstallTimeoutTest {
    @Test
    fun `defaults to 30000 millis when property is absent`() {
        assertEquals(SupervisorInstallTimeout.DEFAULT_MILLIS, SupervisorInstallTimeout.parse(null))
    }

    @ParameterizedTest
    @ValueSource(strings = ["1", "200", "30000"])
    fun `accepts valid millisecond bounds`(raw: String) {
        assertEquals(raw.toLong(), SupervisorInstallTimeout.parse(raw))
    }

    @ParameterizedTest
    @ValueSource(strings = ["", "0", "-5", "30001", "not-a-number"])
    fun `rejects out of range or non numeric timeouts`(raw: String) {
        val failure = assertThrows<IllegalArgumentException> { SupervisorInstallTimeout.parse(raw) }
        assertEquals("mazewall.supervisor.installTimeoutMillis must be in 1..30000", failure.message)
    }
}
