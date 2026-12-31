package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.NewFdFlags
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class SupervisorReplyInterpreterMatrixTest {
    @Test
    fun `helper overload error has only one interrupted terminal attempt`() {
        val fixture = SupervisorBoundaryFixture()
        fixture.replyResult = SupervisorBoundaryFixture.failure(4)
        assertInstanceOf(ReplyExecutionResult.ReplyFailed::class.java, execute(fixture, SupervisorReplyEffect.Error(11)))
        assertEquals(listOf(KernelReply(42, -11, 0, false)), fixture.replies)
    }

    @Test
    fun `invalid descriptor result cannot confirm an injection reply`() {
        val fixture = SupervisorBoundaryFixture()
        fixture.injectionResult = SupervisorBoundaryFixture.success(-1)
        val result = execute(fixture, SupervisorReplyEffect.AddFdAndReply(opened(fixture), NewFdFlags.NONE))
        assertInstanceOf(ReplyExecutionResult.ReplyFailed::class.java, result)
        assertEquals(1, fixture.replies.size)
        assertEquals(listOf(51002), fixture.closed)
    }

    @ParameterizedTest
    @ValueSource(ints = [0, 1, 13])
    fun `success is reported only after the kernel confirms a normal reply`(errno: Int) {
        for (effect in listOf(SupervisorReplyEffect.Continue, SupervisorReplyEffect.Error(13))) {
            val fixture = SupervisorBoundaryFixture()
            if (errno != 0) fixture.replyResult = SupervisorBoundaryFixture.failure(errno)
            val result = execute(fixture, effect)
            if (errno == 0) {
                assertEquals(ReplyExecutionResult.ReplySucceeded, result)
            } else {
                assertInstanceOf(ReplyExecutionResult.ReplyFailed::class.java, result)
            }
            assertEquals(1, fixture.replies.size)
            assertEquals(if (effect is SupervisorReplyEffect.Error) -13 else 0, fixture.replies.single().error)
            assertEquals(if (effect is SupervisorReplyEffect.Error) 0 else 1, fixture.replies.single().flags)
        }
    }

    @ParameterizedTest
    @ValueSource(ints = [0, NativeConstants.ENOENT, NativeConstants.EACCES, NativeConstants.EINTR])
    fun `atomic ADDFD SEND failure never becomes a second reply and always closes its source`(errno: Int) {
        val fixture = SupervisorBoundaryFixture()
        if (errno != 0) fixture.injectionResult = SupervisorBoundaryFixture.failure(errno)
        val result = execute(fixture, SupervisorReplyEffect.AddFdAndReply(opened(fixture), NewFdFlags.NONE))
        if (errno == 0) {
            assertEquals(ReplyExecutionResult.ReplySucceeded, result)
        } else {
            val failure = assertInstanceOf(ReplyExecutionResult.ReplyFailed::class.java, result)
            val expected = if (errno == NativeConstants.ENOENT) {
                UserNotifReplyResult.NotificationGone
            } else {
                UserNotifReplyResult.Failed(errno, UserNotifReplyResult.Operation.ADDFD)
            }
            assertEquals(expected, failure.outcome)
        }
        val attempts = if (errno == NativeConstants.EINTR) 8 else 1
        assertEquals(List(attempts) { KernelReply(42, 0, 0, true) }, fixture.replies)
        assertEquals(listOf(51002), fixture.closed)
    }

    @Test
    fun `post-reply cleanup failure cannot trigger another reply`() {
        val fixture = SupervisorBoundaryFixture()
        fixture.engine.fileSystem.onClose = {
            fixture.closed += it.value
            SupervisorBoundaryFixture.failure(5)
        }
        val result = execute(fixture, SupervisorReplyEffect.AddFdAndReply(opened(fixture), NewFdFlags.NONE))
        assertInstanceOf(ReplyExecutionResult.ReplyFailed::class.java, result)
        assertEquals(1, fixture.replies.size)
        assertEquals(listOf(51002), fixture.closed)
    }

    @Test
    fun `native exception is a terminal failure with no denial retry`() {
        val fixture = SupervisorBoundaryFixture()
        var attempts = 0
        fixture.engine.onIoctl = { _, _, _ ->
            attempts++
            throw IllegalStateException("native boundary failure")
        }
        assertInstanceOf(ReplyExecutionResult.ReplyFailed::class.java, execute(fixture, SupervisorReplyEffect.Continue))
        assertEquals(1, attempts)
    }

    @Test
    fun `protocol violation recycles without a kernel operation`() {
        val fixture = SupervisorBoundaryFixture()
        assertInstanceOf(ReplyExecutionResult.ReplyFailed::class.java, execute(fixture, SupervisorReplyEffect.Recycle("invalid transition")))
        assertEquals(0, fixture.replies.size)
    }

    private fun execute(
        fixture: SupervisorBoundaryFixture,
        effect: SupervisorReplyEffect,
    ): ReplyExecutionResult =
        NativeArena.ofConfined().use { arena ->
            with(arena) { interpreter(fixture).execute(effect, SupervisorReplyContext(42, fixture.context(arena).response)) }
        }

    private fun opened(fixture: SupervisorBoundaryFixture): SupervisorOwnedFd =
        (SupervisorDescriptorResult.from(SupervisorBoundaryFixture.success(51002).testAcquisition(), fixture.engine) as SupervisorDescriptorResult.Opened).descriptor

    private fun interpreter(fixture: SupervisorBoundaryFixture) = SupervisorReplyInterpreter(fixture.engine, fixture.listener)
}
