package dev.mazewall.platform.fd

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeSyscallException
import org.junit.jupiter.api.Test
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ResourceRetirementTest {
    @Test
    fun `applyOrClose returns configured resource on success`() {
        var closed = false
        val resource = AutoCloseable { closed = true }
        val configured = ResourceRetirement.applyOrClose(resource) { /* ok */ }
        assertSame(resource, configured)
        assertEquals(false, closed)
    }

    @Test
    fun `applyOrClose closes resource and preserves primary or fatal failure`() {
        var closed = false
        val primary = IllegalStateException("configure failed")
        val resource = AutoCloseable {
            closed = true
            throw IOException("close failed")
        }
        val thrown = assertFailsWith<IllegalStateException> {
            ResourceRetirement.applyOrClose(resource) { throw primary }
        }
        assertSame(primary, thrown)
        assertTrue(closed)
        assertEquals(1, thrown.suppressed.size)

        val fatalClose = OutOfMemoryError("fatal close")
        val resourceWithFatal = AutoCloseable { throw fatalClose }
        val fatalThrown = assertFailsWith<OutOfMemoryError> {
            ResourceRetirement.applyOrClose(resourceWithFatal) { throw primary }
        }
        assertSame(fatalClose, fatalThrown)

        var normalClosed = false
        val cleanPrimary = IllegalStateException("configure failed cleanly")
        val cleanResource = AutoCloseable { normalClosed = true }
        val normalThrown = assertFailsWith<IllegalStateException> {
            ResourceRetirement.applyOrClose(cleanResource) { throw cleanPrimary }
        }
        assertSame(cleanPrimary, normalThrown)
        assertTrue(normalClosed)
        assertEquals(0, normalThrown.suppressed.size)
    }

    @Test
    fun `transaction commits without closing and rolls back in LIFO order on failure`() {
        val events = mutableListOf<String>()
        val result = ResourceRetirement.transaction {
            bind(AutoCloseable { events += "close-1" })
            bind(AutoCloseable { events += "close-2" })
            "ok"
        }
        assertEquals("ok", result)
        assertTrue(events.isEmpty())

        val failure = IllegalStateException("boom")
        val thrown = assertFailsWith<IllegalStateException> {
            ResourceRetirement.transaction {
                bind(AutoCloseable { events += "close-1" })
                bindCleanup { events += "cleanup-2" }
                bind(AutoCloseable { events += "close-3" })
                throw failure
            }
        }
        assertSame(failure, thrown)
        assertEquals(listOf("close-3", "cleanup-2", "close-1"), events)
    }

    @Test
    fun `RollbackScope asCloseable is idempotent and closes all independently`() {
        val calls = AtomicInteger(0)
        val firstFailure = IOException("first")
        lateinit var closer: java.io.Closeable
        val result = ResourceRetirement.transaction {
            bind(
                AutoCloseable {
                calls.incrementAndGet()
                throw firstFailure
            },
            )
            bind(AutoCloseable { calls.incrementAndGet() })
            closer = asCloseable()
            "committed"
        }
        assertEquals("committed", result)
        val thrown = assertFailsWith<IOException> { closer.close() }
        assertSame(firstFailure, thrown)
        assertEquals(2, calls.get())
        closer.close()
        assertEquals(2, calls.get())
    }

    @Test
    fun `closeAll closes every non-null resource and promotes fatal Error`() {
        val closed = mutableListOf<String>()
        val nonFatal = IOException("non-fatal")
        val fatal = AssertionError("fatal")
        val thrown = assertFailsWith<AssertionError> {
            ResourceRetirement.closeAll(
                null,
                AutoCloseable {
                    closed += "a"
                    throw nonFatal
                },
                AutoCloseable {
                    closed += "b"
                    throw fatal
                },
                AutoCloseable { closed += "c" },
            )
        }
        assertSame(fatal, thrown)
        assertEquals(listOf("a", "b", "c"), closed)
    }

    @Test
    fun `FdEpoch snapshotOwned tracks adopted descriptor with allocation site and removes on retire`() {
        val prev = System.getProperty("mazewall.leakAudit")
        System.setProperty("mazewall.leakAudit", "true")
        try {
            val syntheticFd = 999_123
            val gen = FdEpoch.adoptKernelReuse(syntheticFd)
            try {
                val found = FdEpoch.snapshotOwned().firstOrNull { it.fd == syntheticFd && it.generation == gen }
                assertNotNull(found)
                assertNotNull(found.allocationSite)
            } finally {
                assertTrue(FdEpoch.retire(syntheticFd, gen))
            }
            assertTrue(FdEpoch.snapshotOwned().none { it.fd == syntheticFd && it.generation == gen })
        } finally {
            if (prev == null) System.clearProperty("mazewall.leakAudit") else System.setProperty("mazewall.leakAudit", prev)
        }
    }

    @Test
    fun `runWithCleanup executes cleanup on normal return and merges failures fatal-first`() {
        var cleaned = false
        val value = ResourceRetirement.runWithCleanup(
            action = { 42 },
            cleanup = { attempt { cleaned = true } },
        )
        assertEquals(42, value)
        assertTrue(cleaned)

        val cleanupErr = IOException("cleanup failed")
        val thrownOnReturn = assertFailsWith<IOException> {
            ResourceRetirement.runWithCleanup(
                action = { 7 },
                cleanup = { attempt { throw cleanupErr } },
            )
        }
        assertSame(cleanupErr, thrownOnReturn)

        val actionErr = IllegalStateException("action failed")
        val thrownNonFatal = assertFailsWith<IllegalStateException> {
            ResourceRetirement.runWithCleanup(
                action = { throw actionErr },
                cleanup = { attempt { throw IOException("secondary") } },
            )
        }
        assertSame(actionErr, thrownNonFatal)
        assertEquals(1, thrownNonFatal.suppressed.size)

        val fatalCleanup = AssertionError("fatal cleanup")
        val thrownFatal = assertFailsWith<AssertionError> {
            ResourceRetirement.runWithCleanup(
                action = { throw IllegalStateException("non-fatal action") },
                cleanup = { attempt { throw fatalCleanup } },
            )
        }
        assertSame(fatalCleanup, thrownFatal)
    }

    @Test
    fun `closeMerging handles clean close, null primary, non-fatal suppression, and fatal promotion`() {
        var closed = false
        ResourceRetirement.closeMerging(AutoCloseable { closed = true }, primary = null)
        assertTrue(closed)

        val closeErr = IOException("close err")
        val noPrimary = assertFailsWith<IOException> {
            ResourceRetirement.closeMerging(AutoCloseable { throw closeErr }, primary = null)
        }
        assertSame(closeErr, noPrimary)

        val primary = IllegalStateException("primary")
        ResourceRetirement.closeMerging(AutoCloseable { throw IOException("suppressed") }, primary = primary)
        assertEquals(1, primary.suppressed.size)

        val fatalClose = AssertionError("fatal close")
        val promoted = assertFailsWith<AssertionError> {
            ResourceRetirement.closeMerging(AutoCloseable { throw fatalClose }, primary = IllegalStateException("non-fatal"))
        }
        assertSame(fatalClose, promoted)
    }

    @Test
    fun `Retireable retireAfter applyOrRetire retireAll bindRetireable and retireMerging preserve fatal-first semantics`() {
        var retired = false
        val value = Retireable { retired = true }.retireAfter { 99 }
        assertEquals(99, value)
        assertTrue(retired)

        val primary = IllegalStateException("primary")
        val suppressed = assertFailsWith<IllegalStateException> {
            Retireable { throw IOException("retire err") }.retireAfter { throw primary }
        }
        assertSame(primary, suppressed)
        assertEquals(1, suppressed.suppressed.size)

        val fatal = AssertionError("fatal retire")
        val promoted = assertFailsWith<AssertionError> {
            Retireable { throw fatal }.retireAfter { throw primary }
        }
        assertSame(fatal, promoted)

        var configuredRetired = false
        val okResource = Retireable { configuredRetired = true }
        assertSame(okResource, ResourceRetirement.applyOrRetire(okResource) { })
        assertEquals(false, configuredRetired)
        val applyThrown = assertFailsWith<IllegalStateException> {
            ResourceRetirement.applyOrRetire(okResource) { throw primary }
        }
        assertSame(primary, applyThrown)
        assertTrue(configuredRetired)

        val events = mutableListOf<String>()
        val allErr = IOException("all")
        val allThrown = assertFailsWith<IOException> {
            ResourceRetirement.retireAll(
                null,
                Retireable {
                    events += "r1"
                    throw allErr
                },
                Retireable { events += "r2" },
            )
        }
        assertSame(allErr, allThrown)
        assertEquals(listOf("r1", "r2"), events)

        val rollbackEvents = mutableListOf<String>()
        assertFailsWith<IllegalStateException> {
            ResourceRetirement.transaction {
                bindRetireable(Retireable { rollbackEvents += "b1" })
                bindRetireable(Retireable { rollbackEvents += "b2" })
                throw primary
            }
        }
        assertEquals(listOf("b2", "b1"), rollbackEvents)
    }

    @Test
    fun `RollbackScope bindFd closes live descriptor once and skips already-closed descriptor`() {
        val closedFds = mutableListOf<Int>()
        val fakeFs = FakeCloseFileSystem(closedFds)
        val liveFd = FileDescriptor.acquiredSynthetic(999_201, FileDescriptorRole.Generic)
        val alreadyClosed = FileDescriptor.acquiredSynthetic(999_202, FileDescriptorRole.Generic)
        alreadyClosed.markClosed()
        val failure = IllegalStateException("rollback trigger")
        val thrown = assertFailsWith<IllegalStateException> {
            ResourceRetirement.transaction {
                bindFd(liveFd, fakeFs)
                bindFd(alreadyClosed, fakeFs)
                throw failure
            }
        }
        assertSame(failure, thrown)
        assertEquals(listOf(999_201), closedFds)
        assertEquals(false, liveFd.isLiveForIo())

        val failingFd = FileDescriptor.acquiredSynthetic(999_203, FileDescriptorRole.Generic)
        val errFs = FakeCloseFileSystem(closedFds, errno = 9)
        val scope = RollbackScope()
        scope.bindFd(failingFd, errFs)
        assertFailsWith<NativeCloseFailure> { scope.closeAll() }
    }

    @Test
    fun `RollbackScope bindFd still closes kernel fd when attached arena closed first`() {
        val closedFds = mutableListOf<Int>()
        val fakeFs = FakeCloseFileSystem(closedFds)
        val arena =
            dev.mazewall.ffi.memory.NativeArena
                .ofConfined()
        val fd = FileDescriptor.acquiredSynthetic(999_204, FileDescriptorRole.Generic, arena = arena)
        val scope = RollbackScope()
        scope.bindFd(fd, fakeFs)
        arena.close()
        assertEquals(false, fd.isLiveForIo())
        scope.closeAll()
        assertEquals(listOf(999_204), closedFds)
        assertTrue(FdEpoch.isRetired(999_204))
    }

    @Test
    fun `RollbackScope bindFd retires FdEpoch atomically even when close throws`() {
        val fd = FileDescriptor.acquiredSynthetic(999_205, FileDescriptorRole.Generic)
        val throwingFs =
            object : dev.mazewall.platform.engine.NativeFileSystem {
                override fun open(
                    path: dev.mazewall.ffi.memory.ManagedSegment,
                    flags: dev.mazewall.platform.lifecycle.OpenFlags,
                    mode: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw UnsupportedOperationException()

                override fun openat(
                    dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    path: dev.mazewall.ffi.memory.ManagedSegment,
                    flags: dev.mazewall.platform.lifecycle.OpenFlags,
                    mode: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw UnsupportedOperationException()

                override fun readlink(
                    path: dev.mazewall.ffi.memory.ManagedSegment,
                    buf: dev.mazewall.ffi.memory.ManagedSegment,
                    bufsiz: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw UnsupportedOperationException()

                override fun mmap(
                    addr: Long,
                    length: Long,
                    prot: dev.mazewall.platform.lifecycle.MmapProt,
                    flags: dev.mazewall.platform.lifecycle.MmapFlags,
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    offset: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw UnsupportedOperationException()

                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    return LinuxNative.SyscallResult.Error(5, -1L)
                }
            }
        val scope = RollbackScope()
        scope.bindFd(fd, throwingFs)
        assertFailsWith<NativeCloseFailure> { scope.closeAll() }
        assertTrue(FdEpoch.isRetired(999_205))
        assertEquals(false, fd.isLiveForIo())
    }

    @Test
    fun `ResourceRetirement preserves InterruptedException status across cleanup and finish`() {
        try {
            val retirement = ResourceRetirement()
            retirement.record(InterruptedException("boom"))
            assertNotNull(retirement.failure)
            assertEquals(false, Thread.currentThread().isInterrupted)
            val failure = retirement.finishFailure()
            assertTrue(failure is InterruptedException)
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }

        try {
            Thread.currentThread().interrupt()
            val preInterrupted = ResourceRetirement()
            assertEquals(false, Thread.currentThread().isInterrupted)
            preInterrupted.finish()
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }

    private class FakeCloseFileSystem(
        private val closedFds: MutableList<Int>,
        private val errno: Int = 0,
    ) : dev.mazewall.platform.engine.NativeFileSystem {
        override fun open(
            path: dev.mazewall.ffi.memory.ManagedSegment,
            flags: dev.mazewall.platform.lifecycle.OpenFlags,
            mode: Int,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw UnsupportedOperationException()

        override fun openat(
            dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            path: dev.mazewall.ffi.memory.ManagedSegment,
            flags: dev.mazewall.platform.lifecycle.OpenFlags,
            mode: Int,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw UnsupportedOperationException()

        override fun readlink(
            path: dev.mazewall.ffi.memory.ManagedSegment,
            buf: dev.mazewall.ffi.memory.ManagedSegment,
            bufsiz: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw UnsupportedOperationException()

        override fun mmap(
            addr: Long,
            length: Long,
            prot: dev.mazewall.platform.lifecycle.MmapProt,
            flags: dev.mazewall.platform.lifecycle.MmapFlags,
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            offset: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw UnsupportedOperationException()

        override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            closedFds += fd.value
            FdEpoch.retire(fd.value, fd.generation)
            return if (errno == 0) {
                LinuxNative.SyscallResult.Success(0L)
            } else {
                LinuxNative.SyscallResult.Error(errno, -1L)
            }
        }
    }
}
