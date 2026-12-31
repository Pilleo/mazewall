package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class InstallationAssessmentIntegrationTest : BaseIntegrationTest() {
    @Test
    fun `assess is stable and does not require a fresh JVM`() {
        val first = ContainedExecutors.assessOnProcess(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
        val second = ContainedExecutors.assessOnProcess(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
        assertEquals(first.installable, second.installable)
        assertEquals(first.tsyncRequired, second.tsyncRequired)
        assertFalse(first.virtualThread)
        if (first.installable) {
            first.requireInstallable()
        }
    }
}
