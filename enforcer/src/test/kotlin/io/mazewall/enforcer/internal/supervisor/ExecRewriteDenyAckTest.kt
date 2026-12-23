package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeMemory
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.GuardProcessDescriptors
import io.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicInteger
import java.util.logging.Handler
import java.util.logging.LogRecord
import java.util.logging.Logger

@GuardProcessDescriptors
class ExecRewriteDenyAckTest {
    private fun failingAckChannel(writeCalls: AtomicInteger): SupervisorValidationChannel {
        val mockMemory = object : MockNativeMemory() {
            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                writeCalls.incrementAndGet()
                return LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
            }
        }
        val engine = object : MockNativeEngine(memory = mockMemory) {}.apply {
            onPoll = { fds, _, _ ->
                PollFdSegment.of(fds).setRevents(NativeConstants.POLLOUT)
                LinuxNative.SyscallResult.Success(1L)
            }
        }
        return SupervisorValidationChannel(TestFileDescriptors.replace(7), engine)
    }

    private fun captureSupervisorWarnings(block: () -> Unit): List<String> {
        val logger = Logger.getLogger(SupervisorInstaller::class.java.name)
        val records = mutableListOf<String>()
        val handler = object : Handler() {
            override fun publish(record: LogRecord) {
                records += record.message
            }

            override fun flush() = Unit

            override fun close() = Unit
        }
        logger.addHandler(handler)
        return try {
            block()
            records
        } finally {
            logger.removeHandler(handler)
        }
    }

    @Test
    fun `records deny ack transport failure after complete rewrite read without retrying write`() {
        val writeCalls = AtomicInteger()
        val channel = failingAckChannel(writeCalls)
        val requestBytes = ByteBuffer.allocate(48).array()
        val warnings = try {
            captureSupervisorWarnings {
                SupervisorInstaller.completeParentExecRewrite(DataInputStream(ByteArrayInputStream(requestBytes)), channel)
            }
        } finally {
            channel.retire()
        }

        assertEquals(1, writeCalls.get())
        assertTrue(warnings.any { it.contains("deny ack", ignoreCase = true) }, "Expected deny ack failure log, got: $warnings")
    }

    @Test
    fun `records deny ack transport failure when fallback deny ack fails after rewrite read failure`() {
        val writeCalls = AtomicInteger()
        val channel = failingAckChannel(writeCalls)
        val truncated = ByteArray(8)
        val warnings = try {
            captureSupervisorWarnings {
                SupervisorInstaller.completeParentExecRewrite(DataInputStream(ByteArrayInputStream(truncated)), channel)
            }
        } finally {
            channel.retire()
        }

        assertEquals(1, writeCalls.get())
        assertTrue(warnings.any { it.contains("register rewrite failed") }, "Expected rewrite read failure log, got: $warnings")
        assertTrue(warnings.any { it.contains("deny ack", ignoreCase = true) }, "Expected deny ack failure log, got: $warnings")
    }
}
