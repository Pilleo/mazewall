package io.mazewall.platform.subprocess

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeSubprocess
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.testAcquisition
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SubprocessEpollPollerLincheckTest {
    @Test
    fun `concurrent enqueueUnrestrictedTask racing close executes every task once and closes fds once`() {
        val pool = Executors.newFixedThreadPool(4)
        try {
            repeat(50) { iteration ->
                val wakeup = Semaphore(0)
                val closeCount = AtomicInteger(0)
                val executed = AtomicInteger(0)
                val epfdNum = 71200 + (iteration % 20) * 2
                val wakeFdNum = epfdNum + 1
                val subprocess = object : MockNativeSubprocess() {
                    override fun epollCreate1(flags: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(epfdNum.toLong()).testAcquisition()

                    override fun eventfd(
                        initval: Int,
                        flags: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(wakeFdNum.toLong()).testAcquisition()

                    override fun epollCtl(
                        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
                        op: Int,
                        targetFd: Int,
                        event: ManagedSegment,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

                    override fun epollWait(
                        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
                        events: ManagedSegment,
                        maxEvents: Int,
                        timeoutMillis: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        try {
                            wakeup.acquire()
                        } catch (_: InterruptedException) {
                            Thread.currentThread().interrupt()
                            return LinuxNative.SyscallResult.Error(4, -1L)
                        }
                        return LinuxNative.SyscallResult.Success(0L)
                    }
                }
                val engine = MockNativeEngine(subprocess = subprocess).apply {
                    memory.onWrite = { fd, _, count ->
                        if (fd.value == wakeFdNum) wakeup.release()
                        LinuxNative.SyscallResult.Success(count)
                    }
                    fileSystem.onClose = { fd ->
                        if (fd.value == epfdNum || fd.value == wakeFdNum) closeCount.incrementAndGet()
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                val poller = SubprocessEpollPoller(engine, completionExecutor = { it.run() }, threadName = "lincheck-epoll-$iteration")
                val tasksPerThread = 5
                val producerCount = 3
                val start = CountDownLatch(1)
                val done = CountDownLatch(producerCount + 1)

                repeat(producerCount) {
                    pool.execute {
                        start.await()
                        try {
                            repeat(tasksPerThread) {
                                poller.enqueueUnrestrictedTask { executed.incrementAndGet() }
                            }
                        } finally {
                            done.countDown()
                        }
                    }
                }
                pool.execute {
                    start.await()
                    try {
                        poller.retire()
                    } finally {
                        done.countDown()
                    }
                }

                start.countDown()
                assertTrue(done.await(5, TimeUnit.SECONDS), "SubprocessEpollPoller race deadlocked on iteration $iteration")
                assertEquals(producerCount * tasksPerThread, executed.get(), "Lost or double-executed task on iteration $iteration")
                assertEquals(2, closeCount.get(), "Expected wakeupFd and epfd closed once each on iteration $iteration")
            }
        } finally {
            pool.shutdownNow()
        }
    }
}
