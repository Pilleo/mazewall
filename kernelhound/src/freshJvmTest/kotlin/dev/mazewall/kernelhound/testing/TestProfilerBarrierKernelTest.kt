@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicInteger

@NeedsFreshJvm
class TestProfilerBarrierKernelTest : BaseIntegrationTest() {
    @Test
    fun `showcase C - deterministically reproduces 2-thread lost update across 20 runs and recovers cleanly from pool-size-1 timeout`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "showcaseCBody")
    }

    fun showcaseCBody() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val walletServer = StatefulWalletServer(loopback)
        try {
            val client = WalletClient(loopback, walletServer.port, maxConnections = 4)
            // 1. 20 consecutive 2-thread runs deterministically hit lost update (both withdraw 80 from 100 -> balance 20)
            repeat(20) { runIdx ->
                walletServer.resetBalance(100)
                val barrier =
                    SyscallBarrier
                        .builder()
                        .parties(2)
                        .timeout(Duration.ofSeconds(3))
                        .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(port = walletServer.port, payloadSubstring = "UPDATE wallet SET balance=")))
                        .build()
                val results =
                    KernelHound.withBarrierValue(barrier) {
                        Executors.newVirtualThreadPerTaskExecutor().use { pool ->
                            val a = pool.submit<Boolean> { client.withdrawIfSufficient(80) }
                            val b = pool.submit<Boolean> { client.withdrawIfSufficient(80) }
                            listOf(a.get(), b.get())
                        }
                    }
                assertEquals(listOf(true, true), results, "Run $runIdx did not reproduce double-withdraw")
                assertEquals(20, walletServer.currentBalance(), "Run $runIdx did not reproduce lost update balance=20")
            }

            // 2. Pool-size-1 timeout releases held notification cleanly and subsequent query succeeds
            walletServer.resetBalance(100)
            val singlePoolClient = WalletClient(loopback, walletServer.port, maxConnections = 1)
            val timeoutBarrier =
                SyscallBarrier
                    .builder()
                    .parties(2)
                    .timeout(Duration.ofMillis(250L))
                    .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(port = walletServer.port, payloadSubstring = "UPDATE wallet SET balance=")))
                    .build()
            val timeoutEx =
                assertThrows<BarrierTimeoutException> {
                    KernelHound.withBarrier(timeoutBarrier) {
                        Executors.newVirtualThreadPerTaskExecutor().use { pool ->
                            val a = pool.submit<Boolean> { singlePoolClient.withdrawIfSufficient(30) }
                            val b = pool.submit<Boolean> { singlePoolClient.withdrawIfSufficient(30) }
                            val firstOk = a.get()
                            val secondOk = b.get()
                            assertTrue(firstOk && secondOk)
                        }
                    }
                }
            assertEquals(1, timeoutEx.arrivedParties)
            assertEquals(2, timeoutEx.expectedParties)
            assertTrue(
                timeoutEx.message.orEmpty().contains("connection pool", ignoreCase = true),
                "Expected pool diagnostic in ${timeoutEx.message}",
            )
            // Verify connection pool and socket recovered cleanly after timeout auto-release
            assertEquals(40, singlePoolClient.queryBalance())
        } finally {
            KernelHound.shutdown()
            walletServer.close()
        }
    }

    private class WalletClient(
        private val addr: InetAddress,
        private val port: Int,
        maxConnections: Int,
    ) {
        private val poolSemaphore = Semaphore(maxConnections)

        fun queryBalance(): Int {
            poolSemaphore.acquire()
            try {
                Socket(java.net.Proxy.NO_PROXY).use { sock ->
                    sock.connect(InetSocketAddress(addr, port), 5_000)
                    val writer = OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8)
                    val reader = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))
                    writer.write("SELECT balance\n")
                    writer.flush()
                    return reader.readLine().trim().toInt()
                }
            } finally {
                poolSemaphore.release()
            }
        }

        fun withdrawIfSufficient(amount: Int): Boolean {
            poolSemaphore.acquire()
            try {
                Socket(java.net.Proxy.NO_PROXY).use { sock ->
                    sock.connect(InetSocketAddress(addr, port), 5_000)
                    val writer = OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8)
                    val reader = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))
                    writer.write("SELECT balance\n")
                    writer.flush()
                    val current = reader.readLine().trim().toInt()
                    if (current < amount) return false
                    writer.write("UPDATE wallet SET balance=${current - amount}\n")
                    writer.flush()
                    return reader.readLine() == "OK"
                }
            } finally {
                poolSemaphore.release()
            }
        }
    }

    private class StatefulWalletServer(
        addr: InetAddress,
    ) : AutoCloseable {
        private val server = ServerSocket(0, 16, addr)
        private val balance = AtomicInteger(100)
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
                                } catch (_: java.io.IOException) {
                                    break
                                }
                            Thread.ofPlatform().daemon(true).start { handleClient(client) }
                        }
                    }
        }

        fun resetBalance(value: Int) {
            balance.set(value)
        }

        fun currentBalance(): Int = balance.get()

        private fun handleClient(client: Socket) {
            client.use { sock ->
                val reader = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))
                val writer = OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8)
                while (true) {
                    val line = reader.readLine() ?: break
                    when {
                        line == "SELECT balance" -> {
                            writer.write("${balance.get()}\n")
                            writer.flush()
                        }
                        line.startsWith("UPDATE wallet SET balance=") -> {
                            val next = line.removePrefix("UPDATE wallet SET balance=").trim().toInt()
                            balance.set(next)
                            writer.write("OK\n")
                            writer.flush()
                        }
                        else -> {
                            writer.write("ERR\n")
                            writer.flush()
                        }
                    }
                }
            }
        }

        override fun close() {
            server.close()
            worker.join(2_000L)
        }
    }
}
