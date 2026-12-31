package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.ffi.enforcer.networking.SeccompInstallHandshake
import dev.mazewall.ffi.enforcer.networking.SeccompInstallStage
import dev.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Exercises the installer's internal ownership aggregator without fabricating descriptors. */
class CoordinatorCleanupTest {
    @Test
    fun `direct Throwable cannot skip either owner cleanup`() {
        val owner = ResourceRetirement()
        val original = Throwable("direct throwable")
        var listenerCloses = 0
        var socketCloses = 0
        owner.attempt { throw original }
        owner.attempt { listenerCloses++ }
        owner.attempt { socketCloses++ }
        assertSame(original, runCatching { owner.finish() }.exceptionOrNull())
        assertEquals(1, listenerCloses)
        assertEquals(1, socketCloses)
    }

    @Test
    fun `fatal close outranks direct Throwable while later cleanup still runs`() {
        val owner = ResourceRetirement()
        val original = Throwable("transfer failed")
        val fatal = AssertionError("listener close failed")
        var socketCloses = 0
        owner.attempt { throw original }
        owner.attempt { throw fatal }
        owner.attempt { socketCloses++ }
        assertSame(fatal, runCatching { owner.finish() }.exceptionOrNull())
        assertTrue(fatal.suppressed.any { it === original })
        assertEquals(1, socketCloses)
    }

    @Test
    fun `late coordinator fatal remains observable after first handshake failure`() {
        val handshake = SeccompInstallHandshake({})
        val original = IllegalStateException("first failure")
        val fatal = AssertionError("late close failure")
        handshake.fail(original)
        val cleanup = ResourceRetirement()
        var closeCount = 0
        cleanup.attempt {
            closeCount++
            throw fatal
        }
        assertSame(fatal, runCatching { SupervisorSeccompNotifInstaller.reportCoordinatorOutcome(cleanup, handshake) }.exceptionOrNull())
        assertSame(original, runCatching { handshake.checkActive() }.exceptionOrNull())
        assertTrue(fatal.suppressed.any { it === original })
        assertEquals(1, closeCount)
    }

    @Test
    fun `reportCoordinatorOutcome throws finishFailure result when fatal occurs`() {
        val handshake = SeccompInstallHandshake({})
        val absorbed = IllegalStateException("earlier absorbing failure")
        val fatal = AssertionError("fatal coordinator cleanup")
        handshake.fail(absorbed)
        val cleanup = ResourceRetirement()
        cleanup.attempt { throw fatal }
        val thrown = runCatching { SupervisorSeccompNotifInstaller.reportCoordinatorOutcome(cleanup, handshake) }.exceptionOrNull()
        assertSame(fatal, thrown)
        assertTrue(fatal.suppressed.contains(absorbed))
    }

    @Test
    fun `tracee cleanup promotes fatal without replacing first handshake failure`() {
        val real = LinuxNative.snapshot()
        val listener = real.networking
            .socket(1, 1 or dev.mazewall.ffi.NativeConstants.SOCK_CLOEXEC, 0)
            .getFdOrThrow("cleanup test listener", FileDescriptorRole.SeccompNotif)
        val original = Throwable("initial failure")
        val fatal = AssertionError("listener close failed")
        val closes = AtomicInteger()
        val publications = AtomicInteger()
        val native = MockNativeEngine(
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closes.incrementAndGet()
                    real.fileSystem
                        .close(fd)
                        .getOrThrow("close test listener")
                    throw fatal
                }
            },
        )
        val handshake = SeccompInstallHandshake({ publications.incrementAndGet() })
        handshake.advance(SeccompInstallStage.Applied)
        val reference = AtomicReference<FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>?>(listener)
        val result = SupervisorSeccompNotifInstaller.cleanupFailedInstallation(handshake, reference, native, original)
        assertSame(fatal, result)
        assertTrue(fatal.suppressed.any { it === original })
        assertSame(original, runCatching { handshake.checkActive() }.exceptionOrNull())
        assertEquals(1, closes.get())
        assertEquals(1, publications.get())
        assertEquals(null, reference.get())
    }

    @Test
    fun `interruption is retained and cleanup still runs`() {
        val ended = CountDownLatch(1)
        val result = AtomicReference<Throwable?>()
        val flag = AtomicReference(false)
        val closed = AtomicReference(false)
        val thread = Thread {
            val owner = ResourceRetirement()
            val interrupted = InterruptedException("interrupted")
            owner.attempt { throw interrupted }
            owner.attempt { closed.set(true) }
            result.set(runCatching { owner.finish() }.exceptionOrNull())
            flag.set(Thread.currentThread().isInterrupted)
            ended.countDown()
        }
        thread.start()
        assertTrue(ended.await(5, TimeUnit.SECONDS))
        thread.join()
        assertTrue(result.get() is InterruptedException)
        assertTrue(flag.get())
        assertTrue(closed.get())
    }
}
