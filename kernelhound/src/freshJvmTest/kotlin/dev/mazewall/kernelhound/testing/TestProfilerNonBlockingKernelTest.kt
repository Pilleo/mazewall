@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ViolationRule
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
import java.util.concurrent.locks.LockSupport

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
            runCleanNonBlockingCase(spec, loopback, echo.port)
            runNativeSleepCase(spec, usleep)
            runBlockingFileCase(spec, tempFile)
            runAllowlistedBlockingCallCase(tempFile, usleep)
            runUnboundCarrierSleepCase(usleep)
        } finally {
            KernelHound.shutdown()
            echo.close()
            Files.deleteIfExists(tempFile)
        }
    }

    private fun runCleanNonBlockingCase(
        spec: NonBlockingSpec,
        loopback: InetAddress,
        port: Int,
    ) {
        KernelHound.assertNonBlockingThreads(spec) {
            val vt =
                Thread.ofVirtual().name("clean-nb-vt").start {
                    KernelHound.enterTask().use {
                        LockSupport.parkNanos(15_000_000L) // Workload delay: verify VirtualThread park unmounts cleanly
                        exerciseNonBlockingChannel(loopback, port)
                    }
                }
            vt.join(5_000L)
            assertTrue(!vt.isAlive)
        }
    }

    private fun exerciseNonBlockingChannel(
        loopback: InetAddress,
        port: Int,
    ) {
        SocketChannel.open().use { ch ->
            ch.configureBlocking(false)
            ch.connect(InetSocketAddress(loopback, port))
            while (!ch.finishConnect()) {
                LockSupport.parkNanos(1_000_000L)
            }
            val out = ByteBuffer.wrap("PING\n".toByteArray(StandardCharsets.UTF_8))
            while (out.hasRemaining()) {
                val wrote = ch.write(out)
                assertTrue(wrote >= 0)
                if (out.hasRemaining()) LockSupport.parkNanos(1_000_000L)
            }
            val inp = ByteBuffer.allocate(5)
            while (inp.hasRemaining()) {
                val n = ch.read(inp)
                if (n < 0) break
                if (n == 0) LockSupport.parkNanos(1_000_000L)
            }
        }
    }

    private fun runNativeSleepCase(
        spec: NonBlockingSpec,
        usleep: java.lang.invoke.MethodHandle,
    ) {
        // Native FFM libc usleep(10_000) routes to clock_nanosleep/nanosleep and trips BLOCKING_SLEEP_ON_NONBLOCKING_THREAD.
        val sleepErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertNonBlockingThreads(spec) {
                    val vt =
                        Thread.ofVirtual().name("ffm-sleep-vt").start {
                            KernelHound.enterTask().use {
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
    }

    private fun runBlockingFileCase(
        spec: NonBlockingSpec,
        tempFile: java.nio.file.Path,
    ) {
        val fileErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertNonBlockingThreads(spec) {
                    val vt =
                        Thread.ofVirtual().name("file-read-vt").start {
                            KernelHound.enterTask().use {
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
    }

    private fun runAllowlistedBlockingCallCase(
        tempFile: java.nio.file.Path,
        usleep: java.lang.invoke.MethodHandle,
    ) {
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("allowlisted-blocking-call")
                .ignoreClasspathJars(true)
                .allowBlockingCallsInside(TestProfilerNonBlockingKernelTest::class.java, "allowlistedDiskRead")
                .allowBlockingCallsInside(TestProfilerNonBlockingKernelTest::class.java, "allowlistedSleep")
                .build()
        KernelHound.assertNonBlockingThreads(spec) {
            val vt =
                Thread.ofVirtual().name("allowlisted-vt").start {
                    KernelHound.enterTask().use {
                        allowlistedDiskRead(tempFile)
                        allowlistedSleep(usleep)
                    }
                }
            vt.join(5_000L)
            assertTrue(!vt.isAlive)
        }
        val err =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertNonBlockingThreads(spec) {
                    val vt =
                        Thread.ofVirtual().name("unallowlisted-vt").start {
                            KernelHound.enterTask().use {
                                val bytes = Files.readAllBytes(tempFile)
                                assertTrue(bytes.isNotEmpty())
                            }
                        }
                    vt.join(5_000L)
                    assertTrue(!vt.isAlive)
                }
            }
        assertTrue(
            err.violations.any { it.rule == ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD },
            "Expected un-allowlisted file read to throw BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD in ${err.message}",
        )
    }

    private fun allowlistedDiskRead(tempFile: java.nio.file.Path) {
        val bytes = Files.readAllBytes(tempFile)
        assertTrue(bytes.isNotEmpty())
    }

    private fun allowlistedSleep(usleep: java.lang.invoke.MethodHandle) {
        val rc = usleep.invokeExact(2_000) as Int
        assertTrue(rc == 0)
    }

    private fun runUnboundCarrierSleepCase(usleep: java.lang.invoke.MethodHandle) {
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("unbound-carrier-purity")
                .includeUnboundMatchingThreads()
                .forbidContendedFutex()
                .build()
        val err =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertNonBlockingThreads(spec) {
                    val vt =
                        Thread.ofVirtual().name("unbound-usleep-vt").start {
                            val rc = usleep.invokeExact(2_000) as Int
                            assertTrue(rc == 0)
                        }
                    vt.join(5_000L)
                    assertTrue(!vt.isAlive)
                }
            }
        assertTrue(
            err.violations.any { it.rule == ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD },
            "Expected BLOCKING_SLEEP_ON_NONBLOCKING_THREAD in ${err.message}",
        )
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
                        Thread.ofPlatform().daemon(true).name("mock-nb-echo-handler").start {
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
