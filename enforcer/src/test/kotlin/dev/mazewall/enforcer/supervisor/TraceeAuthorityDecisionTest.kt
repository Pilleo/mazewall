package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class TraceeAuthorityDecisionTest {
    @Test
    fun `denied preparation cannot gain execution authority from a later decision`() {
        val denied = SupervisorRoute.Abort(13, "permission")
        for (decision in listOf(SupervisorRoute.InjectFd, SupervisorRoute.Continue)) {
            assertEquals(denied, TraceeAuthorityDecisionPolicy.evaluate(denied, decision))
        }
    }

    @Test
    fun `only prepared JVM request consumes a JVM decision and repeated request fails closed`() {
        assertEquals(SupervisorRoute.Continue, TraceeAuthorityDecisionPolicy.evaluate(SupervisorRoute.AskJvm, SupervisorRoute.Continue))
        assertEquals(SupervisorRoute.InjectFd, TraceeAuthorityDecisionPolicy.evaluate(SupervisorRoute.InjectFd, SupervisorRoute.Continue))
        assertEquals(1, assertInstanceOf(SupervisorRoute.Abort::class.java, TraceeAuthorityDecisionPolicy.evaluate(SupervisorRoute.AskJvm, SupervisorRoute.AskJvm)).errno)
    }
}
