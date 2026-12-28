@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.portal.testing

import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalStateLostException
import loopback.sample.LoopbackEchoContract
import loopback.sample.LoopbackEchoImpl
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalLoopbackHarnessTest {
    @Test
    fun `round-trips real synthesized stub and codec over in-memory frame queue`() {
        PortalLoopbackHarness
            .open(LoopbackEchoContract::class.java, LoopbackEchoImpl::class.java.name)
            .use { harness ->
                assertEquals("hello, mazewall", harness.service.greet("mazewall"))
                assertEquals(1, harness.callCount)
                assertEquals(2, harness.recordedFrames.size)
                assertEquals("Request", harness.recordedFrames[0].kind)
                assertEquals("Response", harness.recordedFrames[1].kind)
            }
    }

    @Test
    fun `injects UnknownCompletion, WorkerCrash, MalformedPayload, StateLost, and CallbackReentrancy`() {
        PortalLoopbackHarness
            .open(LoopbackEchoContract::class.java, LoopbackEchoImpl::class.java.name)
            .use { harness ->
                val pinBefore = harness.createHandlePin(slotId = 7)
                assertEquals(harness.workerEpoch, pinBefore.requireLive().workerEpoch)

                harness.injectFault(PortalLoopbackFault.UnknownCompletion)
                val unknown = assertFailsWith<PortalCallException> { harness.service.greet("a") }
                assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, unknown.evidence)

                harness.injectFault(PortalLoopbackFault.WorkerCrash("boom"))
                val crash = assertFailsWith<PortalCallException> { harness.service.greet("b") }
                assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, crash.evidence)
                assertFailsWith<PortalCallException> { pinBefore.requireLive() }

                harness.injectFault(PortalLoopbackFault.MalformedPayload(byteArrayOf(0x7F, 0x7F)))
                assertFailsWith<PortalMalformedPayloadException> { harness.service.greet("c") }

                harness.injectFault(PortalLoopbackFault.CallbackReentrancy)
                val reentrant = assertFailsWith<PortalCallException> { harness.service.greet("d") }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, reentrant.evidence)

                harness.injectFault(PortalLoopbackFault.StateLost)
                assertTrue(harness.isStateLost)
                assertFailsWith<PortalStateLostException> { harness.service.greet("e") }
                assertFailsWith<PortalStateLostException> { harness.service.greet("f") }

                harness.resetStateLost()
                assertFalse(harness.isStateLost)
                assertEquals("hello, recovered", harness.service.greet("recovered"))
            }
    }
}
