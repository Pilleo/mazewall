@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.kernelhound.api.CallAttribution
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.api.SbobEffect
import dev.mazewall.kernelhound.api.ScopeOptions
import dev.mazewall.kernelhound.api.ScopedProfiler
import dev.mazewall.kernelhound.api.VanishedSocketPolicy
import dev.mazewall.kernelhound.internal.scoped.JfrSocketWriteRecorder
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.use
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.StandardSocketOptions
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
                    // 0. Clean no-TCP default scope passes, performs ZERO JFR temp dumps, and leaves zero PID-owned temp files.
                    assertTrue(JfrSocketWriteRecorder.isAvailable(), "Expected jdk.jfr availability for scoped JFR verification")
                    val tmpDir = File(System.getProperty("java.io.tmpdir", "/tmp"))
                    val ownJfrPrefix = JfrSocketWriteRecorder.tempFilePrefix
                    val beforeDumps = JfrSocketWriteRecorder.dumpCount()
                    assertEquals(0, countTempFilesWithPrefix(tmpDir, ownJfrPrefix))
                    val clean = ScopedProfiler.capture("clean-noop") { }
                    clean.assertNoTcp()
                    assertEquals(beforeDumps, JfrSocketWriteRecorder.dumpCount(), "Clean default scope must perform zero JFR temp dumps")
                    assertEquals(0, countTempFilesWithPrefix(tmpDir, ownJfrPrefix))

                    // 1. Vanished silent close with >60ms pause before close on FIRST JFR scope (no false ringWrapped).
                    Socket(Proxy.NO_PROXY).use { silentFirst ->
                        silentFirst.connect(InetSocketAddress(loopback, vanishPort), 5_000)
                        val disambiguatedSilent = ScopedProfiler.capture(
                            "vanish-silent-first",
                            ScopeOptions.builder().vanishedSocketPolicy(VanishedSocketPolicy.JFR_DISAMBIGUATED).build(),
                        ) {
                            Thread.sleep(75L) // Workload delay: exceed legacy 50ms JFR threshold
                            silentFirst.close()
                        }
                        assertFalse(disambiguatedSilent.jfrRingWrapped, "First scope with >60ms delay must not report ringWrapped")
                        disambiguatedSilent.assertNoTcp()
                    }
                    assertEquals(beforeDumps + 1L, JfrSocketWriteRecorder.dumpCount(), "Expected JFR dump on vanished socket scope")

                    verifySocketMatrix(loopback, port, vanishPort)
                    assertTrue(JfrSocketWriteRecorder.dumpCount() > beforeDumps + 1L, "Expected positive JFR dump count across matrix scopes")
                    assertEquals(0, countTempFilesWithPrefix(tmpDir, ownJfrPrefix))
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

    private fun countTempFilesWithPrefix(
        tmpDir: File,
        prefix: String,
    ): Int =
        checkNotNull(tmpDir.listFiles { _, name -> name.startsWith(prefix) }) {
            "Expected readable java.io.tmpdir directory: $tmpDir"
        }.size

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
                val warmSbob = ScopedProfiler.capture("warm-tx") {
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
                val twoSocketSbob = ScopedProfiler.capture("two-conn-tx") {
                    roundTrip(warm1, "tx-a")
                    roundTrip(warm2, "tx-b")
                }
                twoSocketSbob.assertOnlyTcpTo("127.0.0.1", port).assertMaxActiveSockets(port, max = 2)
                assertThrows<SbobAssertionError> { twoSocketSbob.assertMaxActiveSockets(port, max = 1) }

                // 5. captureValue + exception/abort lifecycle.
                val captured = ScopedProfiler.captureValue("value-scope") {
                    roundTrip(warm1, "value")
                    42
                }
                assertEquals(42, captured.value)
                captured.behavior.assertOnlyTcpTo("127.0.0.1", port)

                assertThrows<IllegalArgumentException> {
                    ScopedProfiler.capture("failing-scope") {
                        throw IllegalArgumentException("boom")
                    }
                }
                val handle = ScopedProfiler.begin("closed-once")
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
            ScopedProfiler.capture("vanish-fail-closed") {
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
            ScopedProfiler.capture(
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
        val ephemeral = ScopedProfiler.capture(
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
                val sbob = ScopedProfiler.capture("raw-native-write") {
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

    @Test
    fun `detects client-bind collision against external child loopback listener under TCP_INFO and ephemeral JFR`() {
        assertTrue(ScopedProfiler.isSupported(), "Expected Linux TCP_INFO + SO_COOKIE support in freshJvmTest")
        val loopback1 = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val javaBin =
            java.nio.file.Path
                .of(System.getProperty("java.home"), "bin", "java")
                .toString()
        val child =
            ProcessBuilder(javaBin, "-cp", System.getProperty("java.class.path"), ExternalLoopbackEchoMain::class.java.name)
                .redirectError(ProcessBuilder.Redirect.INHERIT)
                .start()
        try {
            val childPort =
                child.inputStream
                    .bufferedReader(StandardCharsets.UTF_8)
                    .readLine()
                    ?.trim()
                    ?.toIntOrNull()
                    ?: error("ExternalLoopbackEchoMain did not report a listening port")
            // 1. Default TCP_INFO: bind the decoy listener FIRST on an OS-assigned 127.0.0.1:P with SO_REUSEADDR +
            //    SO_REUSEPORT (preventing TIME_WAIT/ephemeral-port collisions with parallel forks and avoiding TOCTOU),
            //    then bind+connect the client socket on the EXACT same 127.0.0.1:P. Bare `local.port in listeningPorts`
            //    silently hid this socket; reverse-4-tuple catches it.
            ServerSocket().use { decoyListener ->
                decoyListener.reuseAddress = true
                decoyListener.setOption(StandardSocketOptions.SO_REUSEPORT, true)
                decoyListener.bind(InetSocketAddress(loopback1, 0))
                val decoyPort = decoyListener.localPort

                Socket(Proxy.NO_PROXY).use { spoofWarm ->
                    spoofWarm.reuseAddress = true
                    spoofWarm.setOption(StandardSocketOptions.SO_REUSEPORT, true)
                    spoofWarm.bind(InetSocketAddress(loopback1, decoyPort))
                    spoofWarm.soTimeout = 5_000
                    spoofWarm.connect(InetSocketAddress(loopback1, childPort), 5_000)
                    roundTrip(spoofWarm, "warmup")

                    val sbob =
                        ScopedProfiler.capture("client-bind-collision-tcp-info") {
                            roundTrip(spoofWarm, "exfil-payload")
                        }
                    val hits = sbob.effects.filterIsInstance<SbobEffect.TcpTransfer>().filter { it.remotePort == childPort }
                    assertTrue(
                        hits.any { it.socketKey.soCookie != 0L && it.bytesDelta > 0L },
                        "Expected TCP_INFO to catch exact 127.0.0.1:$decoyPort client-bind collision to child port $childPort: ${sbob.effects}",
                    )
                    assertThrows<SbobAssertionError> { sbob.assertNoTcp() }
                }
            }

            // 2. Ephemeral JFR capture must also detect a short-lived client on 127.0.0.1:P when P is listening at scope end.
            ServerSocket().use { ephemeralDecoy ->
                ephemeralDecoy.reuseAddress = true
                ephemeralDecoy.setOption(StandardSocketOptions.SO_REUSEPORT, true)
                ephemeralDecoy.bind(InetSocketAddress(loopback1, 0))
                val ephemeralPort = ephemeralDecoy.localPort
                val ephemeral =
                    ScopedProfiler.capture(
                        "client-bind-collision-ephemeral",
                        ScopeOptions.builder().detectEphemeralViaJfr(true).build(),
                    ) {
                        Socket(Proxy.NO_PROXY).use { spoofTmp ->
                            spoofTmp.reuseAddress = true
                            spoofTmp.setOption(StandardSocketOptions.SO_REUSEPORT, true)
                            spoofTmp.bind(InetSocketAddress(loopback1, ephemeralPort))
                            spoofTmp.soTimeout = 5_000
                            spoofTmp.connect(InetSocketAddress(loopback1, childPort), 5_000)
                            roundTrip(spoofTmp, "ephemeral-exfil")
                        }
                    }
                assertTrue(
                    ephemeral.effects.any { it is SbobEffect.TcpTransfer && it.remotePort == childPort },
                    "Expected ephemeral JFR to catch exact 127.0.0.1:$ephemeralPort client-bind collision to child port $childPort: ${ephemeral.effects}",
                )
                assertThrows<SbobAssertionError> { ephemeral.assertNoTcp() }
            }
        } finally {
            child.outputStream.close()
            if (!child.waitFor(3L, TimeUnit.SECONDS)) {
                child.destroyForcibly()
                child.waitFor(3L, TimeUnit.SECONDS)
            }
        }
    }
}

internal object ExternalLoopbackEchoMain {
    @JvmStatic
    fun main(args: Array<String>) {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        ServerSocket(0, 8, loopback).use { server ->
            println(server.localPort)
            System.out.flush()
            val pool = Executors.newCachedThreadPool()
            val shutdownThread =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .start {
                        System.`in`.read()
                        server.close()
                    }
            try {
                while (!server.isClosed) {
                    val accepted =
                        try {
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
            } finally {
                shutdownThread.interrupt()
                pool.shutdownNow()
            }
        }
    }
}
