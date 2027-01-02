@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.IsolatedTestRunner
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

@NeedsFreshJvm
class TestProfilerFfmPoolFaultKernelTest : BaseIntegrationTest() {
    @Test
    fun `injects EPIPE and EAGAIN into 15-char colliding Panama FFM pipe pool with sibling parked in epoll_wait`() {
        val args =
            if (System.getProperty("mazewall.testing.allowBpfOnlyDaemonWithoutLandlock") == "true") {
                listOf("-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true")
            } else {
                emptyList()
            }
        IsolatedProcessTester.runIsolatedTestWithJvmArgs(
            IsolatedTestRunner::class.java.name,
            args,
            javaClass.name,
            "ffmPoolFaultBody",
        )
    }

    fun ffmPoolFaultBody() {
        Arena.ofShared().use { arena ->
            val ffm = FfmSyscalls.bind()
            val dataPipe = ffm.createPipe(arena)
            val wakePipe = ffm.createPipe(arena)
            val epfd = ffm.epollCreate1()
            check(epfd >= 0) { "epoll_create1 failed" }
            ffm.epollAddRead(arena, epfd, wakePipe[0])

            val stop = AtomicBoolean(false)
            val epollEntered = CountDownLatch(1)
            val writerReady = CountDownLatch(1)
            val writeCommands = ArrayBlockingQueue<CountDownLatch>(4)
            val lastWriteResult = AtomicReference<Pair<Long, Int>?>(null)
            val workerFailure = AtomicReference<Throwable?>(null)
            val buf = arena.allocate(64L)
            buf.set(ValueLayout.JAVA_BYTE, 0L, 'X'.code.toByte())

            val epollThread =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("ffm-pipe-queue-1")
                    .start {
                        try {
                            val events = arena.allocate(16L)
                            epollEntered.countDown()
                            while (!stop.get()) {
                                val rc = FfmEpollWaiter.epoll_wait(ffm.epollWait, epfd, events, 1, -1)
                                if (rc > 0 && stop.get()) break
                            }
                        } catch (t: Throwable) {
                            workerFailure.compareAndSet(null, t)
                        }
                    }

            val writerThread =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("ffm-pipe-queue-0")
                    .start {
                        try {
                            writerReady.countDown()
                            while (!stop.get()) {
                                val done = writeCommands.poll(100L, TimeUnit.MILLISECONDS) ?: continue
                                lastWriteResult.set(FfmPipeWriter.writePipe(ffm.write, ffm.errnoOffset, arena, dataPipe[1], buf, 16L))
                                done.countDown()
                            }
                        } catch (t: Throwable) {
                            workerFailure.compareAndSet(null, t)
                        }
                    }

            try {
                assertTrue(epollEntered.await(5L, TimeUnit.SECONDS))
                assertTrue(writerReady.await(5L, TimeUnit.SECONDS))
                awaitParkedInFfmEpoll(epollThread)

                val epipeFault =
                    SyscallFault
                        .builder()
                        .matcher(SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of(FfmPipeWriter::class.java.name)))
                        .errno(FaultErrno.Standard.EPIPE)
                        .maxInjections(1)
                        .includeUnboundThreads(true)
                        .requireMatched(true)
                        .build()
                val epipeResult =
                    KernelHound.withFaultValue(epipeFault) {
                        val done = CountDownLatch(1)
                        writeCommands.add(done)
                        assertTrue(done.await(5L, TimeUnit.SECONDS))
                        lastWriteResult.get()
                    } ?: error("Expected live Linux seccomp_unotify support")
                assertEquals(1, epipeResult.injected.size)
                assertEquals(FaultErrno.Standard.EPIPE, epipeResult.injected[0].errno)
                assertEquals(-1L, epipeResult.value?.first)
                assertEquals(FaultErrno.Standard.EPIPE.code, epipeResult.value?.second)
                assertTrue(!epipeResult.injected[0].matchedFrame.isNullOrBlank())

                val eagainFault =
                    SyscallFault
                        .builder()
                        .matcher(
                            SyscallMatcher.custom("nonStdioWriteFromStack(${FfmPipeWriter::class.java.name})") { ctx ->
                                (ctx.syscallName == "write" || ctx.syscallName == "writev" || ctx.syscallName == "pwrite64") &&
                                    ctx.fdMetadata != null &&
                                    ctx.stackTrace.any { it.className.startsWith(FfmPipeWriter::class.java.name) }
                            },
                        ).errno(FaultErrno.Standard.EAGAIN)
                        .maxInjections(1)
                        .includeUnboundThreads(true)
                        .requireMatched(true)
                        .build()
                val eagainResult =
                    KernelHound.withFaultValue(eagainFault) {
                        val done = CountDownLatch(1)
                        writeCommands.add(done)
                        assertTrue(done.await(5L, TimeUnit.SECONDS))
                        lastWriteResult.get()
                    } ?: error("Expected live Linux seccomp_unotify support")
                assertEquals(1, eagainResult.injected.size)
                assertEquals(FaultErrno.Standard.EAGAIN, eagainResult.injected[0].errno)
                assertEquals(-1L, eagainResult.value?.first)
                assertEquals(FaultErrno.Standard.EAGAIN.code, eagainResult.value?.second)
                assertTrue(!eagainResult.injected[0].matchedFrame.isNullOrBlank())
                workerFailure.get()?.let { throw it }
            } finally {
                stop.set(true)
                ffm.writeOneByte(arena, wakePipe[1])
                writerThread.join(5_000L)
                epollThread.join(5_000L)
                ffm.closeFd(dataPipe[0])
                ffm.closeFd(dataPipe[1])
                ffm.closeFd(wakePipe[0])
                ffm.closeFd(wakePipe[1])
                ffm.closeFd(epfd)
                KernelHound.shutdown()
            }
        }
    }

    private fun awaitParkedInFfmEpoll(thread: Thread) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L)
        while (System.nanoTime() < deadline) {
            if (thread.stackTrace.any { it.className == FfmEpollWaiter::class.java.name && it.methodName == "epoll_wait" }) {
                return
            }
            Thread.onSpinWait()
        }
        error("Timed out waiting for ${thread.name} to park in FfmEpollWaiter.epoll_wait")
    }

    private object FfmEpollWaiter {
        @Suppress("FunctionName")
        fun epoll_wait(
            handle: MethodHandle,
            epfd: Int,
            events: MemorySegment,
            maxEvents: Int,
            timeout: Int,
        ): Int = handle.invokeExact(epfd, events, maxEvents, timeout) as Int
    }

    private object FfmPipeWriter {
        fun writePipe(
            handle: MethodHandle,
            errnoOffset: Long,
            arena: Arena,
            fd: Int,
            buf: MemorySegment,
            count: Long,
        ): Pair<Long, Int> {
            val csLayout = Linker.Option.captureStateLayout()
            val callState = arena.allocate(csLayout)
            val rc = handle.invokeExact(callState, fd, buf, count) as Long
            val errno = callState.get(ValueLayout.JAVA_INT, errnoOffset)
            return rc to errno
        }
    }

    private class FfmSyscalls(
        val write: MethodHandle,
        val epollWait: MethodHandle,
        val errnoOffset: Long,
        private val pipe: MethodHandle,
        private val epollCreate1Handle: MethodHandle,
        private val epollCtl: MethodHandle,
        private val close: MethodHandle,
        private val rawWrite: MethodHandle,
    ) {
        fun createPipe(arena: Arena): IntArray {
            val fds = arena.allocate(8L, 4L)
            val rc = pipe.invokeExact(fds) as Int
            check(rc == 0) { "pipe() failed with $rc" }
            return intArrayOf(fds.get(ValueLayout.JAVA_INT, 0L), fds.get(ValueLayout.JAVA_INT, 4L))
        }

        fun epollCreate1(): Int = epollCreate1Handle.invokeExact(0x80000) as Int

        fun epollAddRead(
            arena: Arena,
            epfd: Int,
            fd: Int,
        ) {
            // Linux x86_64/aarch64 epoll_event: EPOLLIN=1; pack 12 bytes (events u32 + data u64 at offset 4 on x86_64).
            val ev = arena.allocate(16L, 8L)
            ev.set(ValueLayout.JAVA_INT, 0L, 1)
            val dataOffset = if (System.getProperty("os.arch").contains("aarch64")) 8L else 4L
            ev.set(ValueLayout.JAVA_INT, dataOffset, fd)
            val rc = epollCtl.invokeExact(epfd, 1, fd, ev) as Int
            check(rc == 0) { "epoll_ctl ADD failed with $rc" }
        }

        fun writeOneByte(
            arena: Arena,
            fd: Int,
        ) {
            val b = arena.allocate(1L)
            b.set(ValueLayout.JAVA_BYTE, 0L, 1.toByte())
            rawWrite.invokeExact(fd, b, 1L) as Long
        }

        fun closeFd(fd: Int) {
            close.invokeExact(fd) as Int
        }

        companion object {
            fun bind(): FfmSyscalls {
                val linker = Linker.nativeLinker()
                val lookup = linker.defaultLookup()
                val csLayout = Linker.Option.captureStateLayout()
                val errnoOffset = csLayout.byteOffset(MemoryLayout.PathElement.groupElement("errno"))
                val writeHandle =
                    linker.downcallHandle(
                        lookup.find("write").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG),
                        Linker.Option.captureCallState("errno"),
                    )
                val rawWriteHandle =
                    linker.downcallHandle(
                        lookup.find("write").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG),
                    )
                val epollWaitHandle =
                    linker.downcallHandle(
                        lookup.find("epoll_wait").orElseThrow(),
                        FunctionDescriptor.of(
                            ValueLayout.JAVA_INT,
                            ValueLayout.JAVA_INT,
                            ValueLayout.ADDRESS,
                            ValueLayout.JAVA_INT,
                            ValueLayout.JAVA_INT,
                        ),
                    )
                val pipeHandle =
                    linker.downcallHandle(
                        lookup.find("pipe").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS),
                    )
                val epollCreate1Handle =
                    linker.downcallHandle(
                        lookup.find("epoll_create1").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
                    )
                val epollCtlHandle =
                    linker.downcallHandle(
                        lookup.find("epoll_ctl").orElseThrow(),
                        FunctionDescriptor.of(
                            ValueLayout.JAVA_INT,
                            ValueLayout.JAVA_INT,
                            ValueLayout.JAVA_INT,
                            ValueLayout.JAVA_INT,
                            ValueLayout.ADDRESS,
                        ),
                    )
                val closeHandle =
                    linker.downcallHandle(
                        lookup.find("close").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
                    )
                return FfmSyscalls(writeHandle, epollWaitHandle, errnoOffset, pipeHandle, epollCreate1Handle, epollCtlHandle, closeHandle, rawWriteHandle)
            }
        }
    }
}
