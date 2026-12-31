package dev.mazewall.platform.subprocess

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeSubprocess
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.testAcquisition
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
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

    @Test
    fun `controlEpoll and tryRearm reuse poller-owned EpollEventSegment and fail closed after retire`() {
        val wakeup = Semaphore(0)
        val observedEventAddresses = java.util.Collections.synchronizedList(mutableListOf<Long>())
        val subprocess = object : MockNativeSubprocess() {
            override fun epollCreate1(flags: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(72_000L).testAcquisition()

            override fun eventfd(
                initval: Int,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(72_001L).testAcquisition()

            override fun epollCtl(
                epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
                op: Int,
                targetFd: Int,
                event: ManagedSegment,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (op != NativeConstants.EPOLL_CTL_DEL) {
                    observedEventAddresses += event.address()
                }
                return LinuxNative.SyscallResult.Success(0L)
            }

            override fun epollWait(
                epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
                events: ManagedSegment,
                maxEvents: Int,
                timeoutMillis: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                wakeup.acquire()
                return LinuxNative.SyscallResult.Success(0L)
            }
        }
        val engine = MockNativeEngine(subprocess = subprocess).apply {
            memory.onWrite = { fd, _, count ->
                if (fd.value == 72_001) wakeup.release()
                LinuxNative.SyscallResult.Success(count)
            }
            fileSystem.onClose = { LinuxNative.SyscallResult.Success(0L) }
        }
        val poller = SubprocessEpollPoller(engine, completionExecutor = { it.run() }, threadName = "reuse-epoll-test")
        val targetSocket = TestFileDescriptors.adopt(72_010, FileDescriptorRole.UnixSocket)
        val token = poller.allocateToken()
        poller.register(token, targetSocket, NativeConstants.EPOLLIN, PollerRegistration.Socket {})
        poller.rearm(token, targetSocket, NativeConstants.EPOLLIN or NativeConstants.EPOLLONESHOT)
        assertTrue(poller.tryRearm(token, targetSocket, NativeConstants.EPOLLOUT or NativeConstants.EPOLLONESHOT))
        poller.unregister(token, targetSocket)

        assertEquals(4, observedEventAddresses.size, "wakeup ADD + register ADD + rearm MOD + tryRearm MOD")
        assertEquals(1, observedEventAddresses.toSet().size, "all epoll_ctl calls must reuse one poller-owned EpollEventSegment")
        assertTrue(observedEventAddresses.first() != 0L)

        poller.retire()
        assertFalse(poller.tryRearm(token, targetSocket, NativeConstants.EPOLLIN))
        assertThrows(IllegalStateException::class.java) {
            poller.rearm(token, targetSocket, NativeConstants.EPOLLIN)
        }
        assertEquals(4, observedEventAddresses.size, "no epoll_ctl calls may run after poller retire()")
    }
}
