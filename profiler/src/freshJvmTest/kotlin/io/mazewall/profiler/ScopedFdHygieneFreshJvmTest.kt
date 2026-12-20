@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.profiler.api.ScopedProfiler
import org.junit.jupiter.api.Test
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Isolated fresh-JVM FD hygiene verification: confirms zero leaked `/proc/self/fd` `(st_dev, st_ino)`
 * descriptors across aborted scopes, JFR-attributed captures, `MazewallProcess` completions/timeouts,
 * and spawn failures.
 */
@NeedsFreshJvm
class ScopedFdHygieneFreshJvmTest : BaseIntegrationTest() {
    @Test
    fun `aborted scopes JFR dumps and MazewallProcess lifecycle leave zero leaked file descriptors`() {
        assertTrue(ScopedProfiler.isSupported(), "Expected Linux TCP_INFO + SO_COOKIE support in freshJvmTest")

        // Warm up lazy JVM, JFR dump/reader, timeout reaper, and error-path classes BEFORE capturing baseline.
        ScopedProfiler.beginScope("warmup-abort").abort()
        warmUpJfrDump()
        runAndClose(MazewallProcess.builder(Path.of("/bin/true")).start(), Duration.ofSeconds(5))
        runCatching {
            val proc = MazewallProcess.builder(Path.of("/bin/sleep"), "60").start()
            try {
                runAndClose(proc, Duration.ofMillis(100))
            } finally {
                runCatching { proc.onExit().get(5, TimeUnit.SECONDS) }
            }
        }
        runCatching {
            MazewallProcess.builder(Path.of("/nonexistent/mazewall-missing-bin")).start()
        }

        val baseline = snapshotOpenFdInodes()

        repeat(20) { i ->
            ScopedProfiler.beginScope("abort-$i").abort()
        }
        repeat(5) {
            assertEquals(0, runAndClose(MazewallProcess.builder(Path.of("/bin/true")).start(), Duration.ofSeconds(5)))
        }
        repeat(3) {
            val proc = MazewallProcess.builder(Path.of("/bin/sleep"), "60").start()
            val timedOut = runCatching { runAndClose(proc, Duration.ofMillis(100)) }.exceptionOrNull()
            assertTrue(timedOut is TimeoutException, "Expected TimeoutException on /bin/sleep 60, got $timedOut")
            proc.onExit().get(5, TimeUnit.SECONDS)
            ScopedProfiler.captureScope("post-reap") { }.assertNoTcp()
        }
        repeat(3) {
            val failed = runCatching {
                MazewallProcess.builder(Path.of("/nonexistent/mazewall-missing-bin")).start()
            }.exceptionOrNull()
            assertTrue(failed is IOException, "Expected IOException on nonexistent binary start(), got $failed")
        }

        val leaked = snapshotOpenFdInodes() - baseline
        assertTrue(leaked.isEmpty(), "Detected ${leaked.size} leaked FD inode(s): $leaked")
    }

    private fun warmUpJfrDump() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        ServerSocket(0, 4, loopback).use { server ->
            val port = server.localPort
            val t = Thread.ofPlatform().daemon(true).start {
                runCatching {
                    server.accept().use { s ->
                        val buf = ByteArray(16)
                        s.getInputStream().read(buf)
                    }
                }
            }
            Socket(Proxy.NO_PROXY).use { sock ->
                sock.soTimeout = 5_000
                sock.connect(InetSocketAddress(loopback, port), 5_000)
                ScopedProfiler.captureScope("warmup-jfr") {
                    sock.getOutputStream().write("hi".toByteArray(StandardCharsets.UTF_8))
                    sock.getOutputStream().flush()
                }
            }
            t.join(5_000)
        }
    }

    private fun runAndClose(
        proc: io.mazewall.enforcer.api.SandboxedProcess,
        timeout: Duration,
    ): Int =
        try {
            proc.runAndWait(timeout)
        } finally {
            runCatching { proc.outputStream.close() }.getOrNull()
            runCatching { proc.inputStream.close() }.getOrNull()
            runCatching { proc.errorStream.close() }.getOrNull()
        }

    private fun snapshotOpenFdInodes(): Set<Pair<Long, Long>> {
        val entries = File("/proc/self/fd").list() ?: return emptySet()
        val native = LinuxNative.snapshot()
        val inodes = HashSet<Pair<Long, Long>>()
        NativeArena.ofConfined().use { arena ->
            val statBuf = arena.allocate(Layouts.STAT_SIZE, 8L)
            for (name in entries) {
                val fd = name.toIntOrNull() ?: continue
                if (native.fileSystem.fstat(FileDescriptor.generic(fd), statBuf) is LinuxNative.SyscallResult.Success) {
                    val dev = statBuf.readLong(Layouts.STAT_DEV_OFFSET)
                    val ino = statBuf.readLong(Layouts.STAT_INO_OFFSET)
                    inodes += dev to ino
                }
            }
        }
        return inodes
    }
}
