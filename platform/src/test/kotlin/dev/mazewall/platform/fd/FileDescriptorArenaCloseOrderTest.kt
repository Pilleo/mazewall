package dev.mazewall.platform.fd

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeFileSystem
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.lang.foreign.Arena
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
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

    @Test
    fun `closeOwnedResource retires epoch closes arena and preserves primary failure when arena close throws`() {
        val arenaCloseError = IllegalStateException("arena close boom")
        val backing = Arena.ofShared()
        val failingArena =
            NativeArena(
                object : Arena by backing {
                    override fun close() {
                        backing.close()
                        throw arenaCloseError
                    }
                },
                isShared = true,
            )
        val fdValue = 778
        val owned = FileDescriptor.acquiredSynthetic(fdValue, FileDescriptorRole.Generic, failingArena)
        val mockEngine = MockNativeEngine()
        val failingFs =
            object : NativeFileSystem by mockEngine.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    LinuxNative.SyscallResult.Error(5, -1L)
            }

        val thrown = assertThrows<NativeCloseFailure> {
            owned.closeOwnedResource(owned, failingFs)
        }
        assertFalse(failingArena.isAlive, "Arena must be closed even when close(2) returned an error")
        assertFalse(FdEpoch.isLive(fdValue, owned.generation), "FdEpoch entry must be retired")
        assertTrue(thrown.suppressed.contains(arenaCloseError), "Arena close failure must be attached as suppressed")
        assertInstanceOf(NativeCloseFailure::class.java, thrown)
    }

    @Test
    fun `concurrent closeOwnedResource waits until arena close completes before returning`() {
        val arenaEntered = CountDownLatch(1)
        val releaseArena = CountDownLatch(1)
        val arenaFinished = AtomicBoolean(false)
        val backing = Arena.ofShared()
        val slowArena =
            NativeArena(
                object : Arena by backing {
                    override fun close() {
                        arenaEntered.countDown()
                        check(releaseArena.await(5, TimeUnit.SECONDS)) { "Timed out waiting to release arena.close()" }
                        backing.close()
                        arenaFinished.set(true)
                    }
                },
                isShared = true,
            )
        val fdValue = 779
        val owned = FileDescriptor.acquiredSynthetic(fdValue, FileDescriptorRole.Generic, slowArena)
        val mockEngine = MockNativeEngine()
        val okFs =
            object : NativeFileSystem by mockEngine.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    LinuxNative.SyscallResult.Success(0L)
            }

        val first = Thread.ofPlatform().start { owned.closeOwnedResource(owned, okFs) }
        assertTrue(arenaEntered.await(5, TimeUnit.SECONDS))

        val secondStarted = CountDownLatch(1)
        val secondFinished = AtomicBoolean(false)
        val second = Thread.ofPlatform().start {
            secondStarted.countDown()
            owned.closeOwnedResource(owned, okFs)
            secondFinished.set(true)
        }
        assertTrue(secondStarted.await(5, TimeUnit.SECONDS))
        awaitParked(second)
        assertFalse(secondFinished.get(), "Concurrent closeOwnedResource must wait until arena close finishes")
        releaseArena.countDown()
        first.join(5000)
        second.join(5000)
        assertTrue(arenaFinished.get())
        assertTrue(secondFinished.get())
        assertFalse(FdEpoch.isLive(fdValue, owned.generation))
    }

    private fun awaitParked(thread: Thread) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() < deadline) {
            when (thread.state) {
                Thread.State.WAITING, Thread.State.TIMED_WAITING, Thread.State.BLOCKED -> return
                else -> Thread.onSpinWait()
            }
        }
        error("Timed out waiting for thread ${thread.name} to park (state=${thread.state})")
    }
}
