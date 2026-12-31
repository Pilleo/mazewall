package dev.mazewall.platform.lifecycle

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

internal class AttributionKindTest {
    @Test
    fun `exact kind set is stable - wire consumers depend on it`() {
        val names = AttributionKind.entries.map { it.name }
        assertEquals(listOf("NONE", "EXPLICIT_CONTEXT", "AGENT_CONTEXT", "USER_NOTIF_ORACLE"), names)
    }
}
