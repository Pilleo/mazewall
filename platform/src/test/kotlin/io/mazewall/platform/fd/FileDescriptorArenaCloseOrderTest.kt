package io.mazewall.platform.fd

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeFileSystem
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicInteger

class FileDescriptorArenaCloseOrderTest {
    @Test
    fun `closing attached arena before owned fd still dispatches close and retires epoch`() {
        val arena = NativeArena.ofConfined()
        val fdValue = 777
        val owned = FileDescriptor.acquiredSynthetic(fdValue, FileDescriptorRole.Generic, arena)
        val closeCalls = AtomicInteger(0)
        val mockEngine = MockNativeEngine()
        val countingFs =
            object : NativeFileSystem by mockEngine.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closeCalls.incrementAndGet()
                    assertTrue(fd.claimForClose())
                    return LinuxNative.SyscallResult.Success(0L)
                }
            }

        arena.close()
        assertFalse(owned.isLiveForIo(), "Closed arena must disable memory-backed I/O")
        assertTrue(owned.needsKernelClose(), "Owned fd must still require kernel close(2) after arena closes")

        val closed = owned.close(countingFs)
        assertEquals(1, closeCalls.get(), "close(2) must be dispatched exactly once even after arena.close()")
        assertTrue(closed.isClosedType())
        assertFalse(FdEpoch.isLive(fdValue, owned.generation), "FdEpoch entry must be retired after close")
        assertTrue(FdEpoch.snapshotRealOwned().none { it.fd == fdValue })
    }

    @Test
    fun `SyscallResult Success equals and hashCode ignore receipt consumption`() {
        val receiptA = NativeDescriptorReceipt.acquired(101, synthetic = true)
        val receiptB = NativeDescriptorReceipt.acquired(102, synthetic = true)
        val first = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(value = 42L, descriptorReceipts = listOf(receiptA, receiptB))
        val second = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(value = 42L)
        val initialHash = first.hashCode()

        assertEquals(first, second)
        assertEquals(first.hashCode(), second.hashCode())

        val taken = first.takeDescriptorReceipt()
        assertEquals(101, taken.consume(FileDescriptorRole.Generic).value.also { FdEpoch.retire(it, FdEpoch.borrowLiveGeneration(it)) })
        assertEquals(initialHash, first.hashCode(), "hashCode must not mutate when consuming receipts")
        assertEquals(first, second, "equals must depend only on value")
    }
}
