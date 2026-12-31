@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.testing

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.testing.api.IoBoundarySpec
import io.mazewall.testing.api.KernelFaultErrno
import io.mazewall.testing.api.MazewallAssertionError
import io.mazewall.testing.api.SyscallBarrier
import io.mazewall.testing.api.SyscallFault
import io.mazewall.testing.api.SyscallMatcher
import io.mazewall.testing.api.SyscallMatchers
import io.mazewall.testing.api.TestProfiler
import io.mazewall.testing.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.nio.channels.SocketChannel
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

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
                    label = "connect-leak-$idx",
                    matcher = SyscallMatchers.connectFromStack(ConnectWorker::class.java.name, "connectAndMaybeLeak", server.port),
                    expectedSyscall = "connect",
                    leakOnCancel = true,
                ) { cancelled, leaked ->
                    ConnectWorker.connectAndMaybeLeak(loopback, server.port, cancelled, leakOnCancel = true, leaked)
                }
                runCancelIteration(
                    label = "connect-clean-$idx",
                    matcher = SyscallMatchers.connectFromStack(ConnectWorker::class.java.name, "connectAndMaybeLeak", server.port),
                    expectedSyscall = "connect",
                    leakOnCancel = false,
                ) { cancelled, leaked ->
                    ConnectWorker.connectAndMaybeLeak(loopback, server.port, cancelled, leakOnCancel = false, leaked)
                }
                runCancelIteration(
                    label = "write-leak-$idx",
                    matcher = SyscallMatchers.socketWriteFromStack(server.port, WriteWorker::class.java.name, "writeAndMaybeLeak"),
                    expectedSyscall = null,
                    leakOnCancel = true,
                ) { cancelled, leaked ->
                    WriteWorker.writeAndMaybeLeak(loopback, server.port, cancelled, leakOnCancel = true, leaked)
                }
                runCancelIteration(
                    label = "write-clean-$idx",
                    matcher = SyscallMatchers.socketWriteFromStack(server.port, WriteWorker::class.java.name, "writeAndMaybeLeak"),
                    expectedSyscall = null,
                    leakOnCancel = false,
                ) { cancelled, leaked ->
                    WriteWorker.writeAndMaybeLeak(loopback, server.port, cancelled, leakOnCancel = false, leaked)
                }
            }
        } finally {
            TestProfiler.shutdown()
            server.close()
        }
    }

    fun connectFaultBody() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val server = DiscardServer(loopback)
        val leaked = AtomicReference<SocketChannel?>()
        try {
            val ioSpec = leakOnlyBoundarySpec("connect-fault-leak")
            val fault =
                SyscallFault
                    .builder()
                    .matcher(SyscallMatchers.connectFromStack(FaultConnectWorker::class.java.name, "openAndConnect", server.port))
                    .errno(KernelFaultErrno.ETIMEDOUT)
                    .maxInjections(1)
                    .build()
            val assertion =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertIoBoundary(ioSpec) {
                        val result =
                            TestProfiler.withFault(fault) {
                                assertThrows<IOException> {
                                    FaultConnectWorker.openAndConnect(loopback, server.port, leaked)
                                }
                            } ?: error("Expected live Linux seccomp_unotify support")
                        assertEquals(1, result.injected.size)
                        assertEquals("connect", result.injected[0].syscallName)
                        assertEquals(KernelFaultErrno.ETIMEDOUT.errno, result.injected[0].errno)
                        assertEquals("ETIMEDOUT", result.injected[0].errnoName)
                        assertTrue(!result.injected[0].matchedFrame.isNullOrBlank(), "Expected matchedFrame on connect fault")
                    }
                }
            assertTrue(
                assertion.violations.any { it.rule == ViolationRule.FD_LEAK_DETECTED },
                "Expected FD_LEAK_DETECTED after unclosed SocketChannel on ETIMEDOUT, got: ${assertion.violations}",
            )
        } finally {
            leaked.getAndSet(null)?.close()
            TestProfiler.shutdown()
            server.close()
        }
    }

    private fun runCancelIteration(
        label: String,
        matcher: SyscallMatcher,
        expectedSyscall: String?,
        leakOnCancel: Boolean,
        workerTask: (AtomicBoolean, AtomicReference<Socket?>) -> Unit,
    ) {
        val cancelled = AtomicBoolean(false)
        val leakedSocket = AtomicReference<Socket?>()
        val barrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofSeconds(3))
                .matcher(matcher)
                .build()
        val ioSpec = leakOnlyBoundarySpec(label)
        val runBlock: () -> Unit = {
            TestProfiler.assertIoBoundary(ioSpec) {
                TestProfiler.withBarrierControlVoid(barrier) { control ->
                    Executors.newSingleThreadExecutor().use { rawPool ->
                        val pool = TestProfiler.wrap(rawPool)
                        val workerDone = CountDownLatch(1)
                        val future =
                            pool.submit {
                                try {
                                    workerTask(cancelled, leakedSocket)
                                } finally {
                                    workerDone.countDown()
                                }
                            }
                        val arrivals = control.awaitParties(Duration.ofSeconds(3))
                        assertEquals(1, arrivals.size, "Expected 1 held arrival for $label")
                        if (expectedSyscall != null) {
                            assertEquals(expectedSyscall, arrivals[0].syscallName, "Unexpected syscall for $label")
                        }
                        assertEquals(1, control.arrivedCount, "Expected arrivedCount == 1 for $label")
                        assertFalse(control.isReleased, "Expected notification held until release() for $label")
                        cancelled.set(true)
                        future.cancel(true)
                        control.release()
                        assertTrue(control.isReleased, "Expected isReleased == true after release() for $label")
                        assertTrue(workerDone.await(3, TimeUnit.SECONDS), "Worker did not finish for $label")
                    }
                }
            }
        }
        try {
            if (leakOnCancel) {
                val ex = assertThrows<MazewallAssertionError>(runBlock)
                assertTrue(
                    ex.violations.any { it.rule == ViolationRule.FD_LEAK_DETECTED },
                    "Expected FD_LEAK_DETECTED for $label, got: ${ex.violations}",
                )
            } else {
                runBlock()
            }
        } finally {
            leakedSocket.getAndSet(null)?.close()
        }
    }

    private fun leakOnlyBoundarySpec(scopeName: String): IoBoundarySpec =
        IoBoundarySpec
            .builder()
            .scopeName(scopeName)
            .forbidExternalNetwork(false)
            .forbidDiskIo(false)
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

    private class DiscardServer(
        addr: InetAddress,
    ) : AutoCloseable {
        private val server = ServerSocket(0, 16, addr)
        private val worker: Thread

        val port: Int get() = server.localPort

        init {
            worker =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .start {
                        while (!server.isClosed) {
                            val client =
                                try {
                                    server.accept()
                                } catch (_: IOException) {
                                    break
                                }
                            Thread.ofPlatform().daemon(true).start { drain(client) }
                        }
                    }
        }

        private fun drain(client: Socket) {
            client.use { socket ->
                val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))
                try {
                    while (reader.readLine() != null) {
                        // Drain bytes until peer closes.
                    }
                } catch (_: IOException) {
                    // Peer disconnected during cancellation test.
                }
            }
        }

        override fun close() {
            server.close()
            worker.join(2_000L)
        }
    }

    private companion object {
        private const val ITERATIONS = 5
    }
}
