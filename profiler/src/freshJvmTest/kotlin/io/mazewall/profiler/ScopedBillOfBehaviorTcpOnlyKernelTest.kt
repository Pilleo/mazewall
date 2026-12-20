@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.writeByte
import io.mazewall.ffi.memory.writeShort
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.use
import io.mazewall.profiler.api.CallAttribution
import io.mazewall.profiler.api.SbobAssertionError
import io.mazewall.profiler.api.SbobEffect
import io.mazewall.profiler.api.ScopeOptions
import io.mazewall.profiler.api.ScopedProfiler
import io.mazewall.profiler.api.VanishedSocketPolicy
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@NeedsFreshJvm
class ScopedBillOfBehaviorTcpOnlyKernelTest : BaseIntegrationTest() {
    @Test
    fun `detects warm keep-alive native FFM write second socket vanished sockets and opt-in ephemeral writes`() {
        assertTrue(ScopedProfiler.isSupported(), "Expected Linux TCP_INFO + SO_COOKIE support in freshJvmTest")
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val pool = Executors.newCachedThreadPool()

        ServerSocket(0, 16, loopback).use { server ->
            ServerSocket(0, 16, loopback).use { vanishServer ->
                val port = server.localPort
                val vanishPort = vanishServer.localPort
                val acceptMain = startEchoServer(pool, server)
                val acceptVanish = startEchoServer(pool, vanishServer)

                try {
                    // 0. Clean no-TCP default scope passes and writes ZERO JFR temp files.
                    val tmpDir = File(System.getProperty("java.io.tmpdir", "/tmp"))
                    val pid = ProcessHandle.current().pid()
                    val beforeJfrFiles = tmpDir.listFiles { _, name -> name.startsWith("mazewall-sbob-jfr-$pid-") }?.size ?: 0
                    val clean = ScopedProfiler.captureScope("clean-noop") { }
                    clean.assertNoTcp()
                    val afterJfrFiles = tmpDir.listFiles { _, name -> name.startsWith("mazewall-sbob-jfr-$pid-") }?.size ?: 0
                    assertEquals(beforeJfrFiles, afterJfrFiles)

                    // 1. Vanished silent close with >60ms pause before close on FIRST JFR scope (no false ringWrapped).
                    Socket(Proxy.NO_PROXY).use { silentFirst ->
                        silentFirst.connect(InetSocketAddress(loopback, vanishPort), 5_000)
                        val disambiguatedSilent = ScopedProfiler.captureScope(
                            "vanish-silent-first",
                            ScopeOptions.builder().vanishedSocketPolicy(VanishedSocketPolicy.JFR_DISAMBIGUATED).build(),
                        ) {
                            Thread.sleep(75L) // Workload delay: exceed legacy 50ms JFR threshold
                            silentFirst.close()
                        }
                        assertFalse(disambiguatedSilent.jfrRingWrapped, "First scope with >60ms delay must not report ringWrapped")
                        disambiguatedSilent.assertNoTcp()
                    }

                    verifySocketMatrix(loopback, port, vanishPort)
                } finally {
                    acceptMain.cancel(true)
                    acceptVanish.cancel(true)
                    server.close()
                    vanishServer.close()
                    pool.shutdownNow()
                    pool.awaitTermination(5, TimeUnit.SECONDS)
                }
            }
        }
    }

    private fun verifySocketMatrix(
        loopback: InetAddress,
        port: Int,
        vanishPort: Int,
    ) {
        Socket(Proxy.NO_PROXY).use { warm1 ->
            Socket(Proxy.NO_PROXY).use { warm2 ->
                warm1.soTimeout = 5_000
                warm2.soTimeout = 5_000
                warm1.connect(InetSocketAddress(loopback, port), 5_000)
                warm2.connect(InetSocketAddress(loopback, port), 5_000)
                roundTrip(warm1, "warmup-1")
                roundTrip(warm2, "warmup-2")

                // 2. Warm keep-alive transfer: must come from Layer 1 (non-zero socketKey) + JFR stack.
                val warmSbob = ScopedProfiler.captureScope("warm-tx") {
                    roundTrip(warm1, "payload-1")
                }
                val transfers = warmSbob.effects.filterIsInstance<SbobEffect.TcpTransfer>()
                assertTrue(
                    transfers.any { it.remotePort == port && it.bytesDelta > 0L && it.socketKey.soCookie != 0L && it.socketKey.inode != 0L },
                    "Expected Layer 1 warm TCP transfer with non-zero socketKey: ${warmSbob.effects}",
                )
                assertTrue(transfers.any { it.attribution is CallAttribution.JfrStackTrace }, "Expected JFR stack attribution: $transfers")
                warmSbob.assertOnlyTcpTo("127.0.0.1", port).assertMaxActiveSockets(port, max = 1)
                assertThrows<SbobAssertionError> { warmSbob.assertNoTcp() }

                // 3. Raw native FFM write(2) invisible to JFR is still detected as NativeOrUnmatched.
                verifyRawNativeWriteDetected(port)

                // 4. Law 2: second distinct socket to same port fails max=1, passes max=2.
                val twoSocketSbob = ScopedProfiler.captureScope("two-conn-tx") {
                    roundTrip(warm1, "tx-a")
                    roundTrip(warm2, "tx-b")
                }
                twoSocketSbob.assertOnlyTcpTo("127.0.0.1", port).assertMaxActiveSockets(port, max = 2)
                assertThrows<SbobAssertionError> { twoSocketSbob.assertMaxActiveSockets(port, max = 1) }

                // 5. captureScopeValue + exception/abort lifecycle.
                val captured = ScopedProfiler.captureScopeValue("value-scope") {
                    roundTrip(warm1, "value")
                    42
                }
                assertEquals(42, captured.value)
                captured.behavior.assertOnlyTcpTo("127.0.0.1", port)

                assertThrows<IllegalArgumentException> {
                    ScopedProfiler.captureScope("failing-scope") {
                        throw IllegalArgumentException("boom")
                    }
                }
                val handle = ScopedProfiler.beginScope("closed-once")
                handle.abort()
                handle.abort()
                assertThrows<IllegalStateException> { handle.end() }

                verifyVanishedAndEphemeralCases(loopback, vanishPort)
            }
        }
    }

    private fun verifyVanishedAndEphemeralCases(
        loopback: InetAddress,
        vanishPort: Int,
    ) {
        // 6. Vanished sockets on dedicated vanishPort (FAIL_CLOSED vs dirty JFR_DISAMBIGUATED).
        val silentClose = Socket(Proxy.NO_PROXY).apply {
            connect(InetSocketAddress(loopback, vanishPort), 5_000)
        }
        val failClosedSbob = silentClose.use { sock ->
            ScopedProfiler.captureScope("vanish-fail-closed") {
                sock.close()
            }
        }
        assertTrue(failClosedSbob.effects.any { it is SbobEffect.VanishedSocket && it.remotePort == vanishPort })
        assertThrows<SbobAssertionError> { failClosedSbob.assertNoTcp() }

        val writeClose = Socket(Proxy.NO_PROXY).apply {
            soTimeout = 5_000
            connect(InetSocketAddress(loopback, vanishPort), 5_000)
        }
        val disambiguatedDirty = writeClose.use { sock ->
            ScopedProfiler.captureScope(
                "vanish-dirty",
                ScopeOptions.builder().vanishedSocketPolicy(VanishedSocketPolicy.JFR_DISAMBIGUATED).build(),
            ) {
                roundTrip(sock, "last-words")
                sock.close()
            }
        }
        assertTrue(disambiguatedDirty.effects.none { it is SbobEffect.VanishedSocket })
        assertTrue(
            disambiguatedDirty.effects.any {
                it is SbobEffect.TcpTransfer &&
                    it.remotePort == vanishPort &&
                    it.socketKey.soCookie != 0L &&
                    it.socketKey.inode != 0L &&
                    it.attribution is CallAttribution.JfrStackTrace
            },
            "Expected dirty vanished socket to emit attributed TcpTransfer: ${disambiguatedDirty.effects}",
        )

        // 7. Opt-in detectEphemeralViaJfr catches intra-scope connect -> write -> close.
        val ephemeral = ScopedProfiler.captureScope(
            "ephemeral",
            ScopeOptions.builder().detectEphemeralViaJfr(true).build(),
        ) {
            Socket(Proxy.NO_PROXY).use { tmp ->
                tmp.soTimeout = 5_000
                tmp.connect(InetSocketAddress(loopback, vanishPort), 5_000)
                roundTrip(tmp, "ephemeral-write")
            }
        }
        assertTrue(
            ephemeral.effects.any { it is SbobEffect.TcpTransfer && it.remotePort == vanishPort },
            "Expected ephemeral intra-scope write: ${ephemeral.effects}",
        )
    }

    private fun verifyRawNativeWriteDetected(port: Int) {
        val native = LinuxNative.snapshot()
        val fd = native.networking
            .socket(NativeConstants.AF_INET, NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC, 0)
            .getFdOrThrow("raw-native-write-test")
        NativeArena.ofConfined().use { arena ->
            fd.use(native.fileSystem) { sock ->
                val addr = arena.allocate(16L, 4L)
                addr.writeShort(0L, NativeConstants.AF_INET.toShort())
                addr.writeByte(2L, ((port ushr 8) and 0xFF).toByte())
                addr.writeByte(3L, (port and 0xFF).toByte())
                addr.writeByte(4L, 127)
                addr.writeByte(5L, 0)
                addr.writeByte(6L, 0)
                addr.writeByte(7L, 1)
                val connectRes = native.networking.connect(sock, addr, 16)
                assertTrue(connectRes is LinuxNative.SyscallResult.Success, "Native connect failed: $connectRes")
                val payload = arena.allocateFrom("native-ffm")
                val sbob = ScopedProfiler.captureScope("raw-native-write") {
                    val wr = native.memory.write(sock, payload, 10L)
                    assertTrue(wr is LinuxNative.SyscallResult.Success && wr.value == 10L, "Native write failed: $wr")
                }
                val match = sbob.effects.filterIsInstance<SbobEffect.TcpTransfer>().firstOrNull { it.remotePort == port }
                assertTrue(match != null && match.bytesDelta >= 10L, "Expected native TcpTransfer: ${sbob.effects}")
                assertEquals(CallAttribution.NativeOrUnmatched, match.attribution)
            }
        }
    }

    private fun startEchoServer(
        pool: ExecutorService,
        server: ServerSocket,
    ) = pool.submit {
        while (!server.isClosed) {
            val accepted = try {
                server.accept()
            } catch (_: Exception) {
                break
            }
            pool.submit {
                accepted.use { sock ->
                    sock.soTimeout = 5_000
                    val buf = ByteArray(256)
                    while (sock.getInputStream().read(buf) >= 0) {
                        sock.getOutputStream().write("OK".toByteArray(StandardCharsets.UTF_8))
                        sock.getOutputStream().flush()
                    }
                }
            }
        }
    }

    private fun roundTrip(
        socket: Socket,
        msg: String,
    ) {
        socket.getOutputStream().write(msg.toByteArray(StandardCharsets.UTF_8))
        socket.getOutputStream().flush()
        val buf = ByteArray(16)
        val n = socket.getInputStream().read(buf)
        assertEquals("OK", String(buf, 0, n, StandardCharsets.UTF_8))
    }
}
