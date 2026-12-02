package io.mazewall.portal.worker

import io.mazewall.portal.PortalOpenFileLimit
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class PortalWorkerOpenFilesTest {
    @Test
    fun `cap is parsed only in the broker resource prefix`() {
        val flag = PortalOpenFileLimit.ARGUMENT
        assertNull(PortalWorkerOpenFiles.parse(arrayOf("/socket", "--worker-group", flag)))
        assertEquals(128, PortalWorkerOpenFiles.parse(arrayOf("/socket", flag, "128", "--worker-group", flag)))
    }

    @Test
    fun `missing invalid or duplicate prefix limits are rejected`() {
        val flag = PortalOpenFileLimit.ARGUMENT
        assertFailsWith<IllegalArgumentException> { PortalWorkerOpenFiles.parse(arrayOf("/socket", flag)) }
        assertFailsWith<IllegalArgumentException> { PortalWorkerOpenFiles.parse(arrayOf("/socket", flag, "0128")) }
        assertFailsWith<IllegalArgumentException> { PortalWorkerOpenFiles.parse(arrayOf("/socket", flag, "128", flag, "256")) }
    }
}
