@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.profiler.api.MazewallAssertionError
import io.mazewall.profiler.api.NonBlockingSpec
import io.mazewall.profiler.api.TestProfiler
import io.mazewall.profiler.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.ValueLayout
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files

@NeedsFreshJvm
class TestProfilerNonBlockingKernelTest : BaseIntegrationTest() {
    @Test
    fun `showcase B - catches native FFM usleep and blocking file read on VT carrier while allowing VT sleep and non-blocking NIO`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "showcaseBBody")
    }

    fun showcaseBBody() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val echo = startEchoServer(loopback)
        val tempFile = Files.createTempFile("mazewall-nb-", ".tmp")
        Files.writeString(tempFile, "blocking-disk-payload")
        val linker = Linker.nativeLinker()
        val usleepAddr = linker.defaultLookup().find("usleep").orElseThrow()
        val usleep =
            linker.downcallHandle(
                usleepAddr,
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            )
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("carrier-purity-showcase")
                .ignoreClasspathJars(true)
                .build()
        try {
            // Pre-initialize JDK SelectorProvider (avoids one-time ServiceLoader META-INF/services directory scan).
            SocketChannel.open().close()

            // 1. Clean VirtualThread Thread.sleep(15) + non-blocking SocketChannel I/O passes
            TestProfiler.assertNonBlockingThreads(spec) {
                val vt =
                    Thread.ofVirtual().name("clean-nb-vt").start {
                        TestProfiler.enterTask().use {
                            Thread.sleep(15L)
                            SocketChannel.open().use { ch ->
                                ch.configureBlocking(false)
                                ch.connect(InetSocketAddress(loopback, echo.port))
                                while (!ch.finishConnect()) {
                                    Thread.sleep(1L)
                                }
                                val out = ByteBuffer.wrap("PING\n".toByteArray(StandardCharsets.UTF_8))
                                while (out.hasRemaining()) {
                                    val wrote = ch.write(out)
                                    assertTrue(wrote >= 0)
                                    if (out.hasRemaining()) Thread.sleep(1L)
                                }
                                val inp = ByteBuffer.allocate(5)
                                while (inp.hasRemaining()) {
                                    val n = ch.read(inp)
                                    if (n < 0) break
                                    if (n == 0) Thread.sleep(1L)
                                }
                            }
                        }
                    }
                vt.join(5_000L)
                assertTrue(!vt.isAlive)
            }

            // 2. Native FFM libc usleep(10_000) routes to clock_nanosleep/nanosleep and trips BLOCKING_SLEEP_ON_NONBLOCKING_THREAD
            val sleepErr =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertNonBlockingThreads(spec) {
                        val vt =
                            Thread.ofVirtual().name("ffm-sleep-vt").start {
                                TestProfiler.enterTask().use {
                                    val rc = usleep.invokeExact(10_000) as Int
                                    assertTrue(rc == 0)
                                }
                            }
                        vt.join(5_000L)
                        assertTrue(!vt.isAlive)
                    }
                }
            assertTrue(
                sleepErr.violations.any { it.rule == ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD },
                "Expected BLOCKING_SLEEP_ON_NONBLOCKING_THREAD in ${sleepErr.message}",
            )
            assertTrue(
                sleepErr.violations.any { v -> v.stackTrace.any { it.className.contains("TestProfilerNonBlockingKernelTest") } },
                "Expected live Java stack frame from TestProfilerNonBlockingKernelTest in ${sleepErr.message}",
            )

            // 3. Blocking regular-file read trips BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD
            val fileErr =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertNonBlockingThreads(spec) {
                        val vt =
                            Thread.ofVirtual().name("file-read-vt").start {
                                TestProfiler.enterTask().use {
                                    val bytes = Files.readAllBytes(tempFile)
                                    assertTrue(bytes.isNotEmpty())
                                }
                            }
                        vt.join(5_000L)
                        assertTrue(!vt.isAlive)
                    }
                }
            assertTrue(
                fileErr.violations.any { it.rule == ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD },
                "Expected BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD in ${fileErr.message}",
            )
        } finally {
            TestProfiler.shutdown()
            echo.close()
            Files.deleteIfExists(tempFile)
        }
    }

    private fun startEchoServer(addr: InetAddress): EchoServer {
        val server = ServerSocket(0, 8, addr)
        val worker =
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
                        Thread.ofVirtual().start {
                            client.use { sock ->
                                val buf = ByteArray(256)
                                val inp = sock.getInputStream()
                                val out = sock.getOutputStream()
                                while (true) {
                                    val n = inp.read(buf)
                                    if (n <= 0) break
                                    out.write(buf, 0, n)
                                    out.flush()
                                }
                            }
                        }
                    }
                }
        return EchoServer(server, worker)
    }

    private class EchoServer(
        private val server: ServerSocket,
        private val worker: Thread,
    ) : AutoCloseable {
        val port: Int get() = server.localPort

        override fun close() {
            server.close()
            worker.join(2_000L)
        }
    }
}
