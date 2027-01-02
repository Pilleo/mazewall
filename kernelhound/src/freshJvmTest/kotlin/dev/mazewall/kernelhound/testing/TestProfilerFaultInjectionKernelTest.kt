@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.FaultNotTriggeredException
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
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
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.time.Duration

// @ref: docs/architecture/proposal-testing-profiler.md

@NeedsFreshJvm
class TestProfilerFaultInjectionKernelTest : BaseIntegrationTest() {
    @Test
    fun `injects ECONNRESET, ENOSPC, EMFILE, reports unmatched faults, and preserves FD hygiene under nested IoBoundary`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "faultInjectionBody")
    }

    fun faultInjectionBody() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val tempFile = Files.createTempFile("mazewall-fault-test-", ".dat")
        val openTarget = tempFile.resolveSibling("${tempFile.fileName}.open")
        val server = EchoServer(loopback)
        try {
            verifyTcpRetryOnEconnreset(loopback, server.port)
            verifyFileWriteAndForceOnEnospc(tempFile)
            verifyOpenFaultIgnoresLazyClassload(openTarget)
            verifyUnmatchedThrowsFaultNotTriggered()
            verifyNestedIoBoundaryClosesFdOnEnospc(tempFile)
        } finally {
            KernelHound.shutdown()
            server.close()
            Files.deleteIfExists(tempFile)
            Files.deleteIfExists(openTarget)
        }
    }

    private fun verifyTcpRetryOnEconnreset(
        addr: InetAddress,
        port: Int,
    ) {
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(port = port), StackFrameFilter.Matching.of(TcpRetryClient::class.java.name, "writeOnce")))
                .errno(FaultErrno.Standard.ECONNRESET)
                .maxInjections(1)
                .build()
        val result =
            KernelHound.withFaultValue(fault) {
                var firstFailure: IOException? = null
                var response: String? = null
                try {
                    response = TcpRetryClient.writeOnce(addr, port, "PING")
                } catch (ex: IOException) {
                    firstFailure = ex
                }
                assertNotNull(firstFailure, "Attempt 1 must fail with IOException under injected ECONNRESET")
                if (response == null) {
                    response = TcpRetryClient.writeOnce(addr, port, "PING")
                }
                response
            } ?: error("Expected live Linux seccomp_unotify support")
        assertEquals("PONG", result.value)
        assertEquals(1, result.injected.size)
        assertEquals(FaultErrno.Standard.ECONNRESET, result.injected[0].errno)
        assertEquals("ECONNRESET", result.injected[0].errno.displayName)
        assertTrue(
            result.injected[0].syscallName in setOf("write", "writev", "sendto", "sendmsg", "sendmmsg"),
            "Unexpected TCP write syscall: ${result.injected[0].syscallName}",
        )
        assertTrue(!result.injected[0].matchedFrame.isNullOrBlank(), "Expected non-blank matchedFrame")
    }

    private fun verifyFileWriteAndForceOnEnospc(target: Path) {
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of(DiskWriter::class.java.name, "writeAndForce")))
                .errno(FaultErrno.Standard.ENOSPC)
                .maxInjections(1)
                .build()
        val arrivals =
            FileChannel
                .open(
                    target,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING,
                ).use { channel ->
                    KernelHound.withFault(fault) {
                        val failure = assertThrows<IOException> { DiskWriter.writeAndForce(channel, "fault-payload") }
                        assertTrue(
                            failure.message.orEmpty().contains("space", ignoreCase = true) ||
                                failure.message.orEmpty().contains("ENOSPC", ignoreCase = true),
                            "Unexpected ENOSPC IOException message: ${failure.message}",
                        )
                    } ?: error("Expected live Linux seccomp_unotify support")
                }
        assertEquals(1, arrivals.size)
        assertEquals(FaultErrno.Standard.ENOSPC, arrivals[0].errno)
        assertTrue(
            arrivals[0].syscallName in setOf("write", "writev", "pwrite64", "pwritev", "pwritev2", "fsync", "fdatasync"),
            "Expected write/fsync syscall (not openat), got: ${arrivals[0].syscallName}",
        )
        assertTrue(!arrivals[0].matchedFrame.isNullOrBlank(), "Expected non-blank matchedFrame")
    }

    private fun verifyOpenFaultIgnoresLazyClassload(openTarget: Path) {
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.Open(), StackFrameFilter.Matching.of(ResourceOpener::class.java.name)))
                .errno(FaultErrno.Standard.EMFILE)
                .maxInjections(1)
                .ignoreJvmAndClasspathReads(true)
                .build()
        val result =
            KernelHound.withFaultValue(fault) {
                ResourceOpener.loadAndOpenForWrite(openTarget)
            } ?: error("Expected live Linux seccomp_unotify support")
        assertEquals("loaded-ok", result.value)
        assertEquals(1, result.injected.size)
        assertEquals(FaultErrno.Standard.EMFILE, result.injected[0].errno)
        assertTrue(
            result.injected[0].syscallName in setOf("open", "openat", "openat2", "creat"),
            "Expected open-like syscall, got: ${result.injected[0].syscallName}",
        )
        assertTrue(!result.injected[0].matchedFrame.isNullOrBlank(), "Expected non-blank matchedFrame")
    }

    private fun verifyUnmatchedThrowsFaultNotTriggered() {
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(port = 1), StackFrameFilter.Matching.of("dev.mazewall.nonexistent.NeverMatches")))
                .errno(FaultErrno.Standard.ETIMEDOUT)
                .requireMatched(true)
                .build()
        val ex =
            assertThrows<FaultNotTriggeredException> {
                KernelHound.withFault(fault) {
                    val sum = (1..8).sum()
                    assertEquals(36, sum)
                }
            }
        assertEquals(0, ex.skippedOccurrences)
        assertEquals(0, ex.staleDrops)
        assertTrue(ex.message.orEmpty().all { ch -> ch == '\n' || ch.code in 0x20..0x7E })
    }

    private fun verifyNestedIoBoundaryClosesFdOnEnospc(target: Path) {
        val ioSpec =
            IoBoundarySpec
                .builder()
                .scopeName("fault-fd-hygiene")
                .diskPolicy(DiskPolicy.Unrestricted())
                .forbidFdLeaks(true)
                .orphanWindow(Duration.ZERO)
                .build()
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of(DiskWriter::class.java.name, "writeAndForce")))
                .errno(FaultErrno.Standard.ENOSPC)
                .maxInjections(1)
                .build()
        KernelHound.assertIoBoundary(ioSpec) {
            val arrivals =
                FileChannel
                    .open(
                        target,
                        StandardOpenOption.CREATE,
                        StandardOpenOption.WRITE,
                        StandardOpenOption.TRUNCATE_EXISTING,
                    ).use { channel ->
                        KernelHound.withFault(fault) {
                            assertThrows<IOException> { DiskWriter.writeAndForce(channel, "nested-recovery") }
                        } ?: error("Expected live Linux seccomp_unotify support")
                    }
            assertEquals(1, arrivals.size)
            assertTrue(
                arrivals[0].syscallName in setOf("write", "writev", "pwrite64", "pwritev", "pwritev2", "fsync", "fdatasync"),
                "Expected write/fsync syscall (not openat), got: ${arrivals[0].syscallName}",
            )
        }
    }

    private object TcpRetryClient {
        fun writeOnce(
            addr: InetAddress,
            port: Int,
            message: String,
        ): String {
            Socket(Proxy.NO_PROXY).use { socket ->
                socket.connect(InetSocketAddress(addr, port), 5_000)
                val writer = OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8)
                val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))
                writer.write(message)
                writer.write("\n")
                writer.flush()
                return reader.readLine() ?: throw IOException("EOF before reply")
            }
        }
    }

    private object DiskWriter {
        fun writeAndForce(
            channel: FileChannel,
            text: String,
        ) {
            val bytes = text.toByteArray(StandardCharsets.UTF_8)
            channel.write(ByteBuffer.wrap(bytes))
            channel.force(true)
        }
    }

    private object ResourceOpener {
        fun loadAndOpenForWrite(path: Path): String {
            // Trigger lazy classloading on the matched ResourceOpener stack before opening the target file.
            val loaded = LazyClassloadProbe().token()
            val failure =
                assertThrows<IOException> {
                    Files.newOutputStream(path, StandardOpenOption.CREATE, StandardOpenOption.WRITE).use { out ->
                        out.write(1)
                    }
                }
            assertTrue(
                failure.message.orEmpty().contains("Too many open files", ignoreCase = true) ||
                    failure.message.orEmpty().contains("EMFILE", ignoreCase = true),
                "Unexpected EMFILE IOException message: ${failure.message}",
            )
            return loaded
        }
    }

    private class LazyClassloadProbe {
        fun token(): String = "loaded-ok"
    }

    private class EchoServer(
        addr: InetAddress,
    ) : AutoCloseable {
        private val server = ServerSocket(0, 16, addr)
        private val clients = java.util.concurrent.CopyOnWriteArrayList<Thread>()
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
                            clients += Thread.ofPlatform().daemon(true).start { handle(client) }
                        }
                    }
        }

        private fun handle(client: Socket) {
            client.use { socket ->
                val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))
                val writer = OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8)
                val line =
                    try {
                        reader.readLine()
                    } catch (_: IOException) {
                        null
                    }
                if (line == "PING") {
                    writer.write("PONG\n")
                    writer.flush()
                }
            }
        }

        override fun close() {
            server.close()
            worker.join(2_000L)
            clients.forEach { it.join(2_000L) }
        }
    }
}
