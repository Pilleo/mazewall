package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ListenerFdSlotLincheckTest {
    @Test
    fun `concurrent deliver claim and abort preserve exact-once ownership across races`() {
        val pool = Executors.newFixedThreadPool(3)
        try {
            repeat(200) { iteration ->
                val fdNum = 71100 + (iteration % 50)
                val closeCount = AtomicInteger(0)
                val claimCount = AtomicInteger(0)
                val engine = MockNativeEngine().apply {
                    fileSystem.onClose = { fd ->
                        if (fd.value == fdNum) closeCount.incrementAndGet()
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                val slot = ListenerFdSlot()
                val notifFd = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(fdNum)
                val start = CountDownLatch(1)
                val done = CountDownLatch(3)

                pool.execute {
                    start.await()
                    try {
                        slot.deliver(notifFd, Tid(iteration + 1))
                    } catch (_: IllegalStateException) {
                        // Lost race to abortAndCloseIfUnclaimed: close the un-delivered fd.
                        engine.fileSystem.close(notifFd)
                    } finally {
                        done.countDown()
                    }
                }
                pool.execute {
                    start.await()
                    try {
                        val claimed = slot.awaitAndClaim()
                        if (claimed != null) {
                            claimCount.incrementAndGet()
                            engine.fileSystem.close(claimed.first)
                        }
                    } finally {
                        done.countDown()
                    }
                }
                pool.execute {
                    start.await()
                    try {
                        slot.abortAndCloseIfUnclaimed(engine)
                    } finally {
                        done.countDown()
                    }
                }

                start.countDown()
                assertTrue(done.await(5, TimeUnit.SECONDS), "ListenerFdSlot race deadlocked on iteration $iteration")
                assertTrue(claimCount.get() <= 1, "FD claimed more than once on iteration $iteration")
                assertEquals(1, closeCount.get(), "Expected exact-once close on iteration $iteration (claims=${claimCount.get()})")
            }
        } finally {
            pool.shutdownNow()
        }
    }
}
