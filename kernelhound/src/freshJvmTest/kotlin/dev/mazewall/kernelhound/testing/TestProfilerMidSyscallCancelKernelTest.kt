@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemoryLayout
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.channels.SocketChannel
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

// @ref: docs/architecture/proposal-testing-profiler.md

@NeedsFreshJvm
@EnabledIfLinuxAndSupported
class TestProfilerMidSyscallCancelKernelTest : BaseIntegrationTest() {
    @Test
    fun `withBarrierControl deterministically reproduces mid-connect and mid-write cancellation FD leaks 5 of 5`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "midSyscallCancelBody")
    }

    @Test
    fun `withFault ETIMEDOUT with connectFromStack faults connect(2) and catches unclosed SocketChannel leak`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "connectFaultBody")
    }

    fun midSyscallCancelBody() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val server = DiscardServer(loopback)
        try {
            repeat(ITERATIONS) { idx ->
                runCancelIteration(
                    server = server,
                    label = "connect-leak-$idx",
                    matcher = SyscallMatcher.on(SyscallTarget.Connect(port = server.port), StackFrameFilter.Matching.of(ConnectWorker::class.java.name, "connectAndMaybeLeak")),
                    expectedSyscall = "connect",
                    leakOnCancel = true,
                ) { cancelled, leaked ->
                    ConnectWorker.connectAndMaybeLeak(loopback, server.port, cancelled, leakOnCancel = true, leaked)
                }
                runCancelIteration(
                    server = server,
                    label = "connect-clean-$idx",
                    matcher = SyscallMatcher.on(SyscallTarget.Connect(port = server.port), StackFrameFilter.Matching.of(ConnectWorker::class.java.name, "connectAndMaybeLeak")),
                    expectedSyscall = "connect",
                    leakOnCancel = false,
                ) { cancelled, leaked ->
                    ConnectWorker.connectAndMaybeLeak(loopback, server.port, cancelled, leakOnCancel = false, leaked)
                }
                runCancelIteration(
                    server = server,
                    label = "write-leak-$idx",
                    matcher = SyscallMatcher.on(SyscallTarget.SocketWrite(port = server.port), StackFrameFilter.Matching.of(WriteWorker::class.java.name, "writeAndMaybeLeak")),
                    expectedSyscall = null,
                    leakOnCancel = true,
                ) { cancelled, leaked ->
                    WriteWorker.writeAndMaybeLeak(loopback, server.port, cancelled, leakOnCancel = true, leaked)
                }
                runCancelIteration(
                    server = server,
                    label = "write-clean-$idx",
                    matcher = SyscallMatcher.on(SyscallTarget.SocketWrite(port = server.port), StackFrameFilter.Matching.of(WriteWorker::class.java.name, "writeAndMaybeLeak")),
                    expectedSyscall = null,
                    leakOnCancel = false,
                ) { cancelled, leaked ->
                    WriteWorker.writeAndMaybeLeak(loopback, server.port, cancelled, leakOnCancel = false, leaked)
                }
            }
        } finally {
            KernelHound.shutdown()
            server.close()
        }
    }

    fun connectFaultBody() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val server = DiscardServer(loopback)
        val leakedChannel = AtomicReference<SocketChannel?>()
        val leakedRawFd = AtomicInteger(-1)
        try {
            val ioSpec = leakOnlyBoundarySpec("connect-fault-leak")
            // Part 1: OpenJDK 25 SocketChannel auto-closes its FD when connect(2) fails with ETIMEDOUT.
            val jdkFault =
                SyscallFault
                    .builder()
                    .matcher(SyscallMatcher.on(SyscallTarget.Connect(port = server.port), StackFrameFilter.Matching.of(FaultConnectWorker::class.java.name, "openAndConnect")))
                    .errno(FaultErrno.Standard.ETIMEDOUT)
                    .maxInjections(1)
                    .build()
            KernelHound.assertIoBoundary(ioSpec) {
                val result =
                    KernelHound.withFaultValue(jdkFault) {
                        val ioEx =
                            assertThrows<IOException> {
                                FaultConnectWorker.openAndConnect(loopback, server.port, leakedChannel)
                            }
                        assertTrue(
                            ioEx is ConnectException ||
                                ioEx is SocketTimeoutException ||
                                ioEx.message.orEmpty().contains("timed out", ignoreCase = true),
                            "Unexpected exception for injected ETIMEDOUT on connect(2): ${ioEx.javaClass.name}: ${ioEx.message}",
                        )
                    } ?: error("Expected live Linux seccomp_unotify support")
                assertEquals(1, result.injected.size)
                assertEquals("connect", result.injected[0].syscallName)
                assertEquals(FaultErrno.Standard.ETIMEDOUT, result.injected[0].errno)
                assertEquals("ETIMEDOUT", result.injected[0].errno.displayName)
                assertTrue(!result.injected[0].matchedFrame.isNullOrBlank(), "Expected matchedFrame on JDK connect fault")
                assertFalse(leakedChannel.get()?.isOpen ?: true, "Expected JDK 25 SocketChannel to auto-close on connect failure")
            }

            // Part 2: A native/FFM wrapper that forgets to close its raw socket FD on connect(2) ETIMEDOUT is caught by forbidFdLeaks(true).
            val nativeFault =
                SyscallFault
                    .builder()
                    .matcher(SyscallMatcher.on(SyscallTarget.Connect(port = server.port), StackFrameFilter.Matching.of(NativeConnectLeakWorker::class.java.name, "openAndConnectLeakingFd")))
                    .errno(FaultErrno.Standard.ETIMEDOUT)
                    .maxInjections(1)
                    .build()
            val assertion =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(ioSpec) {
                        val result =
                            KernelHound.withFaultValue(nativeFault) {
                                val err = NativeConnectLeakWorker.openAndConnectLeakingFd(server.port, leakedRawFd)
                                assertEquals(FaultErrno.Standard.ETIMEDOUT.code, err, "Expected ETIMEDOUT from FFM connect(2)")
                            } ?: error("Expected live Linux seccomp_unotify support")
                        assertEquals(1, result.injected.size)
                        assertEquals("connect", result.injected[0].syscallName)
                        assertEquals(FaultErrno.Standard.ETIMEDOUT, result.injected[0].errno)
                        assertEquals("ETIMEDOUT", result.injected[0].errno.displayName)
                        assertTrue(!result.injected[0].matchedFrame.isNullOrBlank(), "Expected matchedFrame on FFM connect fault")
                    }
                }
            val socketLeaks = assertion.violations.filter { it.rule == ViolationRule.FD_LEAK_DETECTED && "socket:[" in it.detail }
            assertEquals(
                1,
                socketLeaks.size,
                "Expected exactly 1 socket FD_LEAK_DETECTED after unclosed FFM socket on ETIMEDOUT, got: ${assertion.violations}",
            )
        } finally {
            leakedChannel.getAndSet(null)?.close()
            val rawFd = leakedRawFd.getAndSet(-1)
            if (rawFd >= 0) {
                NativeConnectLeakWorker.closeFd(rawFd)
            }
            KernelHound.shutdown()
            server.close()
        }
    }

    private fun runCancelIteration(
        server: DiscardServer,
        label: String,
        matcher: SyscallMatcher,
        expectedSyscall: String?,
        leakOnCancel: Boolean,
        workerTask: (AtomicBoolean, AtomicReference<Socket?>) -> Unit,
    ) {
        val cancelled = AtomicBoolean(false)
        val leakedSocket = AtomicReference<Socket?>()
        val workerError = AtomicReference<Throwable?>()
        val expectedAccepted = server.currentAcceptedCount() + 1
        val barrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofSeconds(3))
                .matcher(matcher)
                .build()
        val ioSpec = leakOnlyBoundarySpec(label)
        val runBlock: () -> Unit = {
            KernelHound.assertIoBoundary(ioSpec) {
                executeHeldCancel(server, label, expectedSyscall, leakOnCancel, expectedAccepted, barrier, cancelled, leakedSocket, workerError, workerTask)
            }
        }
        try {
            if (leakOnCancel) {
                val ex = assertThrows<MazewallAssertionError>(runBlock)
                val socketLeaks = ex.violations.filter { it.rule == ViolationRule.FD_LEAK_DETECTED && "socket:[" in it.detail }
                assertEquals(
                    1,
                    socketLeaks.size,
                    "Expected exactly 1 client socket FD_LEAK_DETECTED for $label, got: ${ex.violations}",
                )
            } else {
                runBlock()
            }
        } finally {
            leakedSocket.getAndSet(null)?.close()
            server.closeActiveClients()
            server.awaitAllClientsClosed(3_000L)
        }
    }

    private fun executeHeldCancel(
        server: DiscardServer,
        label: String,
        expectedSyscall: String?,
        leakOnCancel: Boolean,
        expectedAccepted: Int,
        barrier: SyscallBarrier,
        cancelled: AtomicBoolean,
        leakedSocket: AtomicReference<Socket?>,
        workerError: AtomicReference<Throwable?>,
        workerTask: (AtomicBoolean, AtomicReference<Socket?>) -> Unit,
    ) {
        KernelHound.withBarrierControl(barrier) { control ->
            Executors.newSingleThreadExecutor().use { rawPool ->
                val pool = KernelHound.wrap(rawPool)
                val workerDone = CountDownLatch(1)
                val future =
                    pool.submit {
                        try {
                            workerTask(cancelled, leakedSocket)
                        } catch (ex: Throwable) {
                            workerError.set(ex)
                        } finally {
                            workerDone.countDown()
                        }
                    }
                try {
                    val arrivals = control.awaitParties(Duration.ofSeconds(3))
                    assertEquals(1, arrivals.size, "Expected 1 held arrival for $label")
                    if (expectedSyscall != null) {
                        assertEquals(expectedSyscall, arrivals[0].syscallName, "Unexpected syscall for $label")
                    }
                    assertEquals(1, control.arrivedCount, "Expected arrivedCount == 1 for $label")
                    assertFalse(control.isReleased, "Expected notification held until release() for $label")
                    cancelled.set(true)
                    future.cancel(true)
                } finally {
                    control.release()
                }
                assertTrue(control.isReleased, "Expected isReleased == true after release() for $label")
                assertTrue(workerDone.await(3, TimeUnit.SECONDS), "Worker did not finish for $label")
                assertNull(workerError.get(), "Unexpected worker failure for $label: ${workerError.get()}")
                assertTrue(server.awaitAcceptedCount(expectedAccepted, 3_000L), "Server did not accept connection for $label")
                if (leakOnCancel) {
                    // Close the server-side accepted FD so /proc/self/fd only sees the leaked client socket.
                    server.closeActiveClients()
                }
                assertTrue(server.awaitAllClientsClosed(3_000L), "Accepted server socket remained open for $label")
            }
        }
    }

    private fun leakOnlyBoundarySpec(scopeName: String): IoBoundarySpec =
        IoBoundarySpec
            .builder()
            .scopeName(scopeName)
            .networkPolicy(NetworkPolicy.Unrestricted())
            .diskPolicy(DiskPolicy.Unrestricted())
            .forbidFdLeaks(true)
            .orphanWindow(Duration.ZERO)
            .build()

    private object ConnectWorker {
        fun connectAndMaybeLeak(
            addr: InetAddress,
            port: Int,
            cancelled: AtomicBoolean,
            leakOnCancel: Boolean,
            leakedOut: AtomicReference<Socket?>,
        ) {
            val socket = Socket(Proxy.NO_PROXY)
            var keepLeaked = false
            try {
                socket.connect(InetSocketAddress(addr, port), 5_000)
                if ((cancelled.get() || Thread.currentThread().isInterrupted) && leakOnCancel) {
                    leakedOut.set(socket)
                    keepLeaked = true
                }
            } catch (ex: IOException) {
                if (leakOnCancel) {
                    leakedOut.set(socket)
                    keepLeaked = true
                } else {
                    throw ex
                }
            } finally {
                if (!keepLeaked) {
                    socket.close()
                }
            }
        }
    }

    private object WriteWorker {
        fun writeAndMaybeLeak(
            addr: InetAddress,
            port: Int,
            cancelled: AtomicBoolean,
            leakOnCancel: Boolean,
            leakedOut: AtomicReference<Socket?>,
        ) {
            val socket = Socket(Proxy.NO_PROXY)
            var keepLeaked = false
            try {
                socket.connect(InetSocketAddress(addr, port), 5_000)
                val writer = OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8)
                writer.write("CANCEL-PROBE\n")
                writer.flush()
                if ((cancelled.get() || Thread.currentThread().isInterrupted) && leakOnCancel) {
                    leakedOut.set(socket)
                    keepLeaked = true
                }
            } catch (ex: IOException) {
                if (leakOnCancel) {
                    leakedOut.set(socket)
                    keepLeaked = true
                } else {
                    throw ex
                }
            } finally {
                if (!keepLeaked) {
                    socket.close()
                }
            }
        }
    }

    private object FaultConnectWorker {
        fun openAndConnect(
            addr: InetAddress,
            port: Int,
            leakedOut: AtomicReference<SocketChannel?>,
        ) {
            val channel = SocketChannel.open()
            leakedOut.set(channel)
            channel.connect(InetSocketAddress(addr, port))
        }
    }

    private object NativeConnectLeakWorker {
        private const val AF_INET = 2
        private const val SOCK_STREAM = 1
        private const val SOCK_CLOEXEC = 0x80000
        private const val SOCKADDR_IN_BYTES = 16L
        private val linker: Linker = Linker.nativeLinker()
        private val lookup = linker.defaultLookup()
        private val captureLayout = Linker.Option.captureStateLayout()
        private val errnoHandle = captureLayout.varHandle(MemoryLayout.PathElement.groupElement("errno"))
        private val socketHandle: MethodHandle =
            linker.downcallHandle(
                lookup.find("socket").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            )
        private val connectHandle: MethodHandle =
            linker.downcallHandle(
                lookup.find("connect").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
                Linker.Option.captureCallState("errno"),
            )
        private val closeHandle: MethodHandle =
            linker.downcallHandle(
                lookup.find("close").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            )

        fun openAndConnectLeakingFd(
            port: Int,
            leakedFdOut: AtomicInteger,
        ): Int {
            val fd = socketHandle.invokeExact(AF_INET, SOCK_STREAM or SOCK_CLOEXEC, 0) as Int
            check(fd >= 0) { "FFM socket() failed with rc=$fd" }
            // Intentionally leave fd open on connect(2) error to model a native leak; caller closes in finally.
            leakedFdOut.set(fd)
            Arena.ofConfined().use { arena ->
                val sockaddr = arena.allocate(SOCKADDR_IN_BYTES)
                sockaddr.set(ValueLayout.JAVA_SHORT, 0L, AF_INET.toShort())
                sockaddr.set(ValueLayout.JAVA_BYTE, 2L, ((port ushr 8) and 0xFF).toByte())
                sockaddr.set(ValueLayout.JAVA_BYTE, 3L, (port and 0xFF).toByte())
                sockaddr.set(ValueLayout.JAVA_BYTE, 4L, 127.toByte())
                sockaddr.set(ValueLayout.JAVA_BYTE, 7L, 1.toByte())
                val callState = arena.allocate(captureLayout)
                val rc = connectHandle.invokeExact(callState, fd, sockaddr, SOCKADDR_IN_BYTES.toInt()) as Int
                check(rc == -1) { "Expected FFM connect(2) to fail with injected ETIMEDOUT, got rc=$rc" }
                return errnoHandle.get(callState, 0L) as Int
            }
        }

        fun closeFd(fd: Int) {
            val rc = closeHandle.invokeExact(fd) as Int
            check(rc == 0) { "FFM close($fd) failed with rc=$rc" }
        }
    }

    private class DiscardServer(
        addr: InetAddress,
    ) : AutoCloseable {
        private val lock = ReentrantLock()
        private val stateChanged = lock.newCondition()
        private val server = ServerSocket(0, 16, addr)
        private val activeClients = LinkedHashSet<Socket>()
        private val clientThreads = ArrayList<Thread>()
        private var acceptedCount = 0
        private val worker: Thread

        val port: Int get() = server.localPort

        init {
            worker =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("discard-server-accept")
                    .start {
                        while (!server.isClosed) {
                            val client =
                                try {
                                    server.accept()
                                } catch (_: IOException) {
                                    break
                                }
                            val thread =
                                Thread
                                    .ofPlatform()
                                    .daemon(true)
                                    .name("discard-server-client")
                                    .unstarted { drain(client) }
                            lock.withLock {
                                acceptedCount += 1
                                activeClients += client
                                clientThreads += thread
                                stateChanged.signalAll()
                            }
                            thread.start()
                        }
                    }
        }

        fun currentAcceptedCount(): Int = lock.withLock { acceptedCount }

        fun awaitAcceptedCount(
            expected: Int,
            timeoutMs: Long,
        ): Boolean = awaitCondition(timeoutMs) { acceptedCount >= expected }

        fun closeActiveClients() {
            val snapshot = lock.withLock { activeClients.toList() }
            for (sock in snapshot) {
                try {
                    sock.close()
                } catch (_: IOException) {
                    // Already closed.
                }
            }
        }

        fun awaitAllClientsClosed(timeoutMs: Long): Boolean = awaitCondition(timeoutMs) { activeClients.isEmpty() }

        private fun awaitCondition(
            timeoutMs: Long,
            predicate: () -> Boolean,
        ): Boolean {
            val startNanos = System.nanoTime()
            val maxNanos = TimeUnit.MILLISECONDS.toNanos(timeoutMs)
            lock.withLock {
                while (!predicate()) {
                    val remaining = maxNanos - (System.nanoTime() - startNanos).coerceAtLeast(0L)
                    if (remaining <= 0L) return false
                    stateChanged.awaitNanos(remaining)
                }
                return true
            }
        }

        private fun drain(client: Socket) {
            try {
                client.use { socket ->
                    try {
                        val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))
                        while (reader.readLine() != null) {
                            // Drain bytes until peer closes.
                        }
                    } catch (_: IOException) {
                        // Peer disconnected or closed by closeActiveClients().
                    }
                }
            } finally {
                lock.withLock {
                    activeClients.remove(client)
                    stateChanged.signalAll()
                }
            }
        }

        override fun close() {
            try {
                server.close()
            } catch (_: IOException) {
                // Already closed.
            }
            closeActiveClients()
            worker.join(2_000L)
            val threads = lock.withLock { clientThreads.toList() }
            threads.forEach { it.join(2_000L) }
        }
    }

    private companion object {
        private const val ITERATIONS = 5
    }
}
