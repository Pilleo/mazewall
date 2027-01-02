package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.internal.scoped.JfrRecordingLifecycle
import dev.mazewall.kernelhound.internal.testing.SupervisorEnqueueOutcome
import dev.mazewall.kernelhound.internal.testing.TestInspectorBridge
import dev.mazewall.kernelhound.internal.testing.TestProfilerBpfFilter
import dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMode
import dev.mazewall.kernelhound.internal.testing.TsyncHandshakeCommand
import dev.mazewall.kernelhound.internal.testing.TwoStepTsyncInstaller
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class Pass2HardeningTest {
    private class FakeRecording(
        val id: Int,
    ) : AutoCloseable {
        var stopped: Int = 0
        var closed: Int = 0

        override fun close() {
            closed++
        }
    }

    @Test
    fun `JfrRecordingLifecycle defers close until all in-flight dumps complete`() {
        val initial = FakeRecording(1)
        val lifecycle =
            JfrRecordingLifecycle(
                initial = initial,
                startNew = { error("should not rotate") },
                stopAction = { it.stopped++ },
            )

        val d1 = lifecycle.beginDump()
        val d2 = lifecycle.beginDump()
        assertSame(initial, d1)
        assertSame(initial, d2)

        lifecycle.retire()
        assertEquals(0, initial.closed, "retire() must defer close while dumps are in flight")
        assertNull(lifecycle.beginDump(), "new dumps must be rejected once retired")

        lifecycle.endDump()
        assertEquals(0, initial.closed, "first exiting dump must not close while another dump is still in flight")

        lifecycle.endDump()
        assertEquals(1, initial.closed, "last exiting dump must close the retired recording exactly once")
    }

    @Test
    fun `JfrRecordingLifecycle closes immediately on retire when no dump is in flight`() {
        val initial = FakeRecording(1)
        val lifecycle =
            JfrRecordingLifecycle(
                initial = initial,
                startNew = { error("should not rotate") },
                stopAction = { it.stopped++ },
            )

        lifecycle.retire()
        lifecycle.retire()

        assertEquals(1, initial.closed)
        assertNull(lifecycle.beginDump())
    }

    @Test
    fun `JfrRecordingLifecycle swallows IllegalStateException and UnsupportedOperationException during rotation`() {
        val initial = FakeRecording(1)
        var attempt = 0
        val lifecycle =
            JfrRecordingLifecycle(
                initial = initial,
                startNew = {
                    attempt++
                    if (attempt == 1) {
                        throw IllegalStateException("recording factory busy")
                    }
                    throw UnsupportedOperationException("JFR unsupported")
                },
                stopAction = { it.stopped++ },
                rotationEventThreshold = 1,
                rotationDumpThreshold = 1,
            )

        assertSame(initial, lifecycle.beginDump())
        lifecycle.recordDumpMetrics(eventCount = 10)
        lifecycle.endDump()
        assertEquals(1, attempt)
        assertSame(initial, lifecycle.currentRecording())
        assertEquals(0, initial.stopped)
        assertEquals(0, initial.closed)

        assertSame(initial, lifecycle.beginDump())
        lifecycle.recordDumpMetrics(eventCount = 20)
        lifecycle.endDump()
        assertEquals(2, attempt)
        assertSame(initial, lifecycle.currentRecording())
        assertEquals(0, initial.stopped)
        assertEquals(0, initial.closed)
    }

    @Test
    fun `isInternalWakeupWrite rejects external child processes writing matching fd`() {
        var checkedExternal = false
        val hostAllowed =
            TestInspectorBridge.isInternalWakeupWrite(
                syscall = Syscall.WRITE,
                args = longArrayOf(17L),
                wakeupFd = 17,
                wakeupFdLive = true,
                tid = 1001,
                isExternalChild = {
                    checkedExternal = true
                    false
                },
            )
        assertTrue(hostAllowed)
        assertTrue(checkedExternal)

        val childRejected =
            TestInspectorBridge.isInternalWakeupWrite(
                syscall = Syscall.WRITE,
                args = longArrayOf(17L),
                wakeupFd = 17,
                wakeupFdLive = true,
                tid = 2002,
                isExternalChild = { true },
            )
        assertFalse(childRejected)

        var shortCircuited = true
        val wrongFd =
            TestInspectorBridge.isInternalWakeupWrite(
                syscall = Syscall.WRITE,
                args = longArrayOf(18L),
                wakeupFd = 17,
                wakeupFdLive = true,
                tid = 1001,
                isExternalChild = {
                    shortCircuited = false
                    false
                },
            )
        assertFalse(wrongFd)
        assertTrue(shortCircuited)
    }

    @Test
    fun `detectGateWaitAbort flags premature WAIT exit with intact gate word and positive result`() {
        val expected = TestProfilerBpfFilter.HANDSHAKE_FUTEX_VAL
        val failure =
            TwoStepTsyncInstaller.detectGateWaitAbort(
                gateWord = expected,
                result = 7L,
                command = TsyncHandshakeCommand.WAIT,
            )
        assertNotNull(failure)
        assertTrue(failure!!.message!!.contains("command=WAIT"))
        assertTrue(failure.message!!.contains("result=7"))

        assertNull(
            TwoStepTsyncInstaller.detectGateWaitAbort(
                gateWord = 0,
                result = 7L,
                command = TsyncHandshakeCommand.WAIT,
            ),
        )
        assertNull(
            TwoStepTsyncInstaller.detectGateWaitAbort(
                gateWord = expected,
                result = -1L,
                command = TsyncHandshakeCommand.WAIT,
            ),
        )
        assertNull(
            TwoStepTsyncInstaller.detectGateWaitAbort(
                gateWord = expected,
                result = 7L,
                command = TsyncHandshakeCommand.PROCEED,
            ),
        )
        assertNull(
            TwoStepTsyncInstaller.detectGateWaitAbort(
                gateWord = expected,
                result = 7L,
                command = TsyncHandshakeCommand.ABORT,
            ),
        )
    }

    @Test
    fun `ModeConfig derives socketOpen from SupervisorReactorMachine on disconnect`() {
        val config = TestSupervisorDaemonMode.ModeConfig()
        val io = TestSupervisorDaemonMode.SocketChannelState()

        assertTrue(config.socketOpen)
        assertFalse(config.passThrough)
        config.update(mask = 0x3, forward = true)
        assertEquals(0x3, config.ruleMask)
        assertTrue(config.forwardFutex)
        assertEquals(SupervisorEnqueueOutcome.Enqueued, io.enqueue(byteArrayOf(1, 2), config.socketOpen))
        assertTrue(io.hasPendingWrites())

        config.onClientDisconnected()
        io.clearWriteQueue()

        assertFalse(config.socketOpen)
        assertTrue(config.passThrough)
        assertEquals(0, config.ruleMask)
        assertFalse(config.forwardFutex)
        assertFalse(io.hasPendingWrites())
        assertEquals(SupervisorEnqueueOutcome.RejectedSocketClosed, io.enqueue(byteArrayOf(3), config.socketOpen))
        assertEquals(1L, io.droppedOutboundFrames)
    }

    @Test
    fun `NotificationLedger deadline comparisons are wrap-safe across Long MAX_VALUE`() {
        val beforeWrap = Long.MAX_VALUE - 50L
        val afterWrap = Long.MIN_VALUE + 20L
        val nowBetween = Long.MAX_VALUE - 10L
        val nowAfter = Long.MIN_VALUE + 30L

        assertTrue(TestSupervisorDaemonMode.isDeadlineReached(nowBetween, beforeWrap))
        assertFalse(TestSupervisorDaemonMode.isDeadlineReached(nowBetween, afterWrap))
        assertEquals(beforeWrap, TestSupervisorDaemonMode.earlierDeadline(beforeWrap, afterWrap))
        assertEquals(beforeWrap, TestSupervisorDaemonMode.earlierDeadline(afterWrap, beforeWrap))

        val ledger = TestSupervisorDaemonMode.NotificationLedger(emptySet())
        ledger.recordHeldBarrier(id = 1L, deadlineNanos = afterWrap)
        ledger.recordHeldBarrier(id = 2L, deadlineNanos = beforeWrap)

        assertEquals(beforeWrap, ledger.earliestDeadlineNanos())

        val firstDrain = ledger.drainExpired(nowBetween)
        assertEquals(listOf(2L), firstDrain.heldBarriers)
        assertTrue(firstDrain.failClosedInFlight.isEmpty())
        assertEquals(afterWrap, ledger.earliestDeadlineNanos())

        val secondDrain = ledger.drainExpired(nowAfter)
        assertEquals(listOf(1L), secondDrain.heldBarriers)
        assertNull(ledger.earliestDeadlineNanos())
    }
}
