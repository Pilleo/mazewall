@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.PreExecLandlockLaunchResult
import dev.mazewall.enforcer.api.SubprocessChannel
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.subprocess.SubprocessReaper
import dev.mazewall.platform.subprocess.SubprocessSocketChannel
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.Optional
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

internal class RealSandboxedProcessUnitTest {
    private class CountingOutputStream : OutputStream() {
        val closes = AtomicInteger(0)

        override fun write(b: Int) = Unit

        override fun close() {
            closes.incrementAndGet()
        }
    }

    private class CountingInputStream(
        payload: ByteArray = ByteArray(0),
    ) : InputStream() {
        private val delegate = ByteArrayInputStream(payload)
        val closes = AtomicInteger(0)

        override fun read(): Int = delegate.read()

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int = delegate.read(b, off, len)

        override fun close() {
            closes.incrementAndGet()
        }
    }

    private class CountingProxyChannel : SubprocessChannel {
        val closes = AtomicInteger(0)
        val shutdowns = AtomicInteger(0)
        override val inputStream: InputStream = InputStream.nullInputStream()
        override val outputStream: OutputStream = OutputStream.nullOutputStream()

        override fun shutdownOutput() {
            shutdowns.incrementAndGet()
        }

        override fun close() {
            closes.incrementAndGet()
        }
    }

    private open class MinimalFakeProcess(
        private val fakePid: Long = 101L,
    ) : Process() {
        override fun pid(): Long = fakePid

        override fun getOutputStream(): OutputStream = OutputStream.nullOutputStream()

        override fun getInputStream(): InputStream = InputStream.nullInputStream()

        override fun getErrorStream(): InputStream = InputStream.nullInputStream()

        override fun waitFor(): Int = 0

        override fun exitValue(): Int = 0

        override fun destroy() = Unit
    }

    private class AutoCloseableFakeProcess(
        fakePid: Long = 202L,
    ) : MinimalFakeProcess(fakePid),
        AutoCloseable {
        val closes = AtomicInteger(0)

        override fun close() {
            closes.incrementAndGet()
        }
    }

    private data class Harness(
        val engine: MockNativeEngine,
        val poller: SubprocessEpollPoller,
        val epollStop: CountDownLatch,
        val signals: MutableList<Int>,
        val groupKills: MutableList<Pair<Int, Int>>,
    ) {
        fun close() {
            epollStop.countDown()
            poller.retire()
        }
    }

    private fun newHarness(): Harness {
        val epollStop = CountDownLatch(1)
        val engine = MockNativeEngine()
        val nextFd = AtomicInteger(500)
        val signals = CopyOnWriteArrayList<Int>()
        val groupKills = CopyOnWriteArrayList<Pair<Int, Int>>()
        engine.process.onPidfdOpen = { _, _ ->
            LinuxNative.SyscallResult
                .Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd.getAndIncrement().toLong())
                .testAcquisition()
        }
        engine.subprocess.onEpollCreate1 = {
            LinuxNative.SyscallResult
                .Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd.getAndIncrement().toLong())
                .testAcquisition()
        }
        engine.subprocess.onEventfd = { _, _ ->
            LinuxNative.SyscallResult
                .Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd.getAndIncrement().toLong())
                .testAcquisition()
        }
        engine.subprocess.onEpollCtl = { _, _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
        engine.subprocess.onEpollWait = { _, _, _, _ ->
            epollStop.await(2, TimeUnit.SECONDS)
            LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
        }
        engine.subprocess.onPidfdSendSignal = { _, sig, _, _ ->
            signals.add(sig)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.process.onKill = { pid, sig ->
            groupKills.add(pid to sig)
            LinuxNative.SyscallResult.Success(0L)
        }
        val poller = SubprocessEpollPoller(engine, threadName = "test-real-sandboxed-poller")
        return Harness(engine, poller, epollStop, signals, groupKills)
    }

    private fun configureWaitidExit(
        engine: MockNativeEngine,
        pid: Int,
        siCode: Int,
        siStatus: Int,
    ) {
        engine.subprocess.onWaitidPidfd = { _, siginfo, _ ->
            siginfo.writeInt(Layouts.SIGINFO_T_SI_PID_OFFSET, pid)
            siginfo.writeInt(Layouts.SIGINFO_T_SI_CODE_OFFSET, siCode)
            siginfo.writeInt(Layouts.SIGINFO_T_SI_STATUS_OFFSET, siStatus)
            LinuxNative.SyscallResult.Success(0L)
        }
    }

    @Test
    fun `RealSandboxedProcess delegates streams lifecycle exit waitFor onExit and toHandle`() {
        val harness = newHarness()
        try {
            val childPid = 4242
            configureWaitidExit(harness.engine, childPid, NativeConstants.CLD_EXITED, 7)
            val reaper = SubprocessReaper.attach(harness.engine, harness.poller, childPid) { Optional.of(ProcessHandle.current()) }
            val stdin = CountingOutputStream()
            val stdout = CountingInputStream("out-data".toByteArray(StandardCharsets.UTF_8))
            val stderr = CountingInputStream("err-data".toByteArray(StandardCharsets.UTF_8))
            val proxy = CountingProxyChannel()
            val proc = RealSandboxedProcess(reaper, stdin, stdout, stderr, proxy)

            assertEquals(childPid.toLong(), proc.pid())
            assertSame(stdin, proc.outputStream)
            assertSame(stdout, proc.inputStream)
            assertSame(stderr, proc.errorStream)
            assertSame(proxy, proc.proxyChannel)
            assertTrue(proc.supportsNormalTermination())
            assertTrue(proc.isAlive)
            assertEquals(ProcessHandle.current(), proc.toHandle())
            assertThrows<IllegalThreadStateException> { proc.exitValue() }
            assertFalse(proc.waitFor(10L, TimeUnit.MILLISECONDS))

            val exitFuture = proc.onExit()
            assertFalse(exitFuture.isDone)

            reaper.onPidfdReadable()
            assertEquals(7, proc.waitFor())
            assertTrue(proc.waitFor(1L, TimeUnit.SECONDS))
            assertEquals(7, proc.exitValue())
            assertFalse(proc.isAlive)
            assertSame(proc, exitFuture.get(2L, TimeUnit.SECONDS))

            val captured = proc.captureOutput(Duration.ofSeconds(2), maxBytes = 64)
            assertEquals(7, captured.exitCode)
            assertEquals("out-data", captured.stdout.toString(StandardCharsets.UTF_8))
            assertEquals("err-data", captured.stderr.toString(StandardCharsets.UTF_8))

            // close() is idempotent and closes stdin, stdout, stderr, and proxyChannel once.
            proc.close()
            proc.close()
            assertEquals(1, stdin.closes.get())
            assertEquals(1, stdout.closes.get())
            assertEquals(1, stderr.closes.get())
            assertEquals(1, proxy.closes.get())
        } finally {
            harness.close()
        }
    }

    @Test
    fun `RealSandboxedProcess runAndWait covers normal exit negative timeout and timeout force-kill`() {
        val harness = newHarness()
        try {
            // Normal exit
            val normalPid = 5100
            configureWaitidExit(harness.engine, normalPid, NativeConstants.CLD_EXITED, 0)
            val normalReaper = SubprocessReaper.attach(harness.engine, harness.poller, normalPid) { Optional.empty() }
            val normalStdin = CountingOutputStream()
            val normalStdout = CountingInputStream()
            val normalStderr = CountingInputStream()
            val normalProc = RealSandboxedProcess(normalReaper, normalStdin, normalStdout, normalStderr)
            normalProc.use {
                assertThrows<IllegalArgumentException> { it.runAndWait(Duration.ofMillis(-1)) }
                normalReaper.onPidfdReadable()
                assertEquals(0, it.runAndWait(Duration.ofSeconds(2)))
            }
            normalProc.close()
            assertEquals(1, normalStdin.closes.get())
            assertEquals(1, normalStdout.closes.get())
            assertEquals(1, normalStderr.closes.get())

            // Timeout triggers destroyForcibly() and reaps child before throwing TimeoutException.
            val timeoutPid = 5101
            configureWaitidExit(harness.engine, timeoutPid, NativeConstants.CLD_KILLED, NativeConstants.SIGKILL)
            val timeoutReaper = SubprocessReaper.attach(harness.engine, harness.poller, timeoutPid) { Optional.empty() }
            harness.engine.subprocess.onPidfdSendSignal = { _, sig, _, _ ->
                harness.signals.add(sig)
                if (sig == NativeConstants.SIGKILL) {
                    timeoutReaper.onPidfdReadable()
                }
                LinuxNative.SyscallResult.Success(0L)
            }
            val timeoutProc =
                RealSandboxedProcess(
                    timeoutReaper,
                    CountingOutputStream(),
                    CountingInputStream(),
                    CountingInputStream(),
                )
            timeoutProc.use {
                assertThrows<TimeoutException> { it.runAndWait(Duration.ofMillis(15)) }
                assertTrue(NativeConstants.SIGKILL in harness.signals)
                assertTrue((-timeoutPid to NativeConstants.SIGKILL) in harness.groupKills)
                assertFalse(it.isAlive)
            }
        } finally {
            harness.close()
        }
    }

    @Test
    fun `RealSandboxedProcess destroy destroyForcibly and absent toHandle behave as specified`() {
        val harness = newHarness()
        try {
            val childPid = Int.MAX_VALUE
            val reaper = SubprocessReaper.attach(harness.engine, harness.poller, childPid) { Optional.empty() }
            val proc =
                RealSandboxedProcess(
                    reaper,
                    CountingOutputStream(),
                    CountingInputStream(),
                    CountingInputStream(),
                )
            proc.use {
                assertThrows<UnsupportedOperationException> { it.toHandle() }
                it.destroy()
                assertEquals(listOf(NativeConstants.SIGTERM), harness.signals)
                assertSame(it, it.destroyForcibly())
                assertEquals(listOf(NativeConstants.SIGTERM, NativeConstants.SIGKILL), harness.signals)
                assertEquals(listOf(-childPid to NativeConstants.SIGKILL), harness.groupKills)
                reaper.detach()
            }
        } finally {
            harness.close()
        }
    }

    @Test
    fun `RealSandboxedProcess detachMonitoringAndCloseStreams closes resources without signaling and is idempotent`() {
        val harness = newHarness()
        try {
            val childPid = 6200
            val reaper = SubprocessReaper.attach(harness.engine, harness.poller, childPid) { Optional.empty() }
            val stdin = CountingOutputStream()
            val stdout = CountingInputStream()
            val stderr = CountingInputStream()
            val proxy = CountingProxyChannel()
            val proc = RealSandboxedProcess(reaper, stdin, stdout, stderr, proxy)

            val exitFuture = proc.onExit()
            proc.detachMonitoringAndCloseStreams()
            proc.detachMonitoringAndCloseStreams()

            assertFalse(proc.isAlive)
            assertTrue(harness.signals.isEmpty())
            assertTrue(harness.groupKills.isEmpty())
            assertEquals(1, stdin.closes.get())
            assertEquals(1, stdout.closes.get())
            assertEquals(1, stderr.closes.get())
            assertEquals(1, proxy.closes.get())
            assertThrows<IllegalStateException> { proc.exitValue() }
            assertThrows<ExecutionException> { exitFuture.get(1L, TimeUnit.SECONDS) }
        } finally {
            harness.close()
        }
    }

    @Test
    fun `RealSubprocessChannel exposes streams shutdownOutput and close`() {
        val harness = newHarness()
        val shutdownCalls = CopyOnWriteArrayList<Pair<Int, Int>>()
        val written = ByteArrayOutputStream()
        val readPayload = "hello-proxy".toByteArray(StandardCharsets.UTF_8)
        val readSent = AtomicBoolean(false)
        val closedFds = CopyOnWriteArrayList<Int>()
        harness.engine.networking.onShutdown = { fd, how ->
            shutdownCalls.add(fd.value to how)
            LinuxNative.SyscallResult.Success(0L)
        }
        harness.engine.memory.onWrite = { _, buf, count ->
            val n = count.toInt()
            val chunk = ByteArray(n)
            ManagedSegment.copy(buf, 0L, chunk, 0, n)
            written.write(chunk)
            LinuxNative.SyscallResult.Success(count)
        }
        harness.engine.memory.onRead = { _, buf, count ->
            if (readSent.compareAndSet(false, true)) {
                val n = minOf(count.toInt(), readPayload.size)
                ManagedSegment.copy(readPayload, 0, buf, 0L, n)
                LinuxNative.SyscallResult.Success(n.toLong())
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        harness.engine.fileSystem.onClose = { fd ->
            closedFds.add(fd.value)
            LinuxNative.SyscallResult.Success(0L)
        }
        try {
            val sockFd = TestFileDescriptors.adopt(777, FileDescriptorRole.UnixSocket)
            val delegate = SubprocessSocketChannel(harness.engine, harness.poller, sockFd)
            val channel = RealSubprocessChannel(delegate)
            try {
                channel.outputStream.write("ping".toByteArray(StandardCharsets.UTF_8))
                assertEquals("ping", written.toString(StandardCharsets.UTF_8))

                val readBuf = ByteArray(readPayload.size)
                val readCount = channel.inputStream.read(readBuf)
                assertEquals(readPayload.size, readCount)
                assertArrayEquals(readPayload, readBuf)
                assertEquals(-1, channel.inputStream.read())

                channel.shutdownOutput()
                assertEquals(listOf(777 to NativeConstants.SHUT_WR), shutdownCalls)
            } finally {
                channel.close()
                channel.close()
            }
            assertEquals(listOf(777), closedFds)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `PreExecLandlockLaunchResult exposes metadata and handles all three detachMonitoringAndCloseStreams branches`() {
        val harness = newHarness()
        try {
            // (a) Backed by RealSandboxedProcess
            val reaper = SubprocessReaper.attach(harness.engine, harness.poller, 7300) { Optional.empty() }
            val stdin = CountingOutputStream()
            val stdout = CountingInputStream()
            val stderr = CountingInputStream()
            val proxy = CountingProxyChannel()
            val sandboxed = RealSandboxedProcess(reaper, stdin, stdout, stderr, proxy)
            val sandboxedResult =
                PreExecLandlockLaunchResult(
                    process = sandboxed,
                    landlockAbi = 8,
                    signalScopedByLandlock = true,
                )
            assertSame(sandboxed, sandboxedResult.process)
            assertEquals(8, sandboxedResult.landlockAbi)
            assertTrue(sandboxedResult.signalScopedByLandlock)
            sandboxedResult.detachMonitoringAndCloseStreams()
            assertFalse(sandboxed.isAlive)
            assertTrue(harness.signals.isEmpty())
            assertEquals(1, stdin.closes.get())
            assertEquals(1, stdout.closes.get())
            assertEquals(1, stderr.closes.get())
            assertEquals(1, proxy.closes.get())

            // (b) Backed by another AutoCloseable Process
            val closeableProc = AutoCloseableFakeProcess()
            val closeableResult =
                PreExecLandlockLaunchResult(
                    process = closeableProc,
                    landlockAbi = 5,
                    signalScopedByLandlock = false,
                )
            assertSame(closeableProc, closeableResult.process)
            assertEquals(5, closeableResult.landlockAbi)
            assertFalse(closeableResult.signalScopedByLandlock)
            closeableResult.detachMonitoringAndCloseStreams()
            assertEquals(1, closeableProc.closes.get())

            // (c) Backed by a plain non-AutoCloseable Process
            val plainProc = MinimalFakeProcess()
            val plainResult =
                PreExecLandlockLaunchResult(
                    process = plainProc,
                    landlockAbi = 1,
                    signalScopedByLandlock = false,
                )
            assertSame(plainProc, plainResult.process)
            assertEquals(1, plainResult.landlockAbi)
            assertFalse(plainResult.signalScopedByLandlock)
            plainResult.detachMonitoringAndCloseStreams()
        } finally {
            harness.close()
        }
    }
}
