@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.CapturedOutput
import dev.mazewall.enforcer.api.SandboxedProcess
import dev.mazewall.enforcer.api.SubprocessChannel
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

internal class SandboxedProcessCaptureTest {
    private class FakeSandboxedProcess(
        private val stdin: OutputStream,
        private val stdout: InputStream,
        private val stderr: InputStream,
        override val proxyChannel: SubprocessChannel? = null,
    ) : SandboxedProcess() {
        private val closed = AtomicBoolean(false)
        val exitFuture = CompletableFuture<Int>()
        val killed = AtomicBoolean(false)

        override fun pid(): Long = 1234L

        override fun getOutputStream(): OutputStream = stdin

        override fun getInputStream(): InputStream = stdout

        override fun getErrorStream(): InputStream = stderr

        override fun isAlive(): Boolean = !exitFuture.isDone

        override fun exitValue(): Int = if (exitFuture.isDone) exitFuture.getNow(-1) else throw IllegalThreadStateException("still alive")

        override fun waitFor(): Int = exitFuture.get()

        override fun waitFor(
            timeout: Long,
            unit: TimeUnit,
        ): Boolean =
            try {
                exitFuture.get(timeout, unit)
                true
            } catch (_: TimeoutException) {
                false
            }

        override fun runAndWait(timeout: Duration): Int = if (waitFor(timeout.toNanos(), TimeUnit.NANOSECONDS)) exitValue() else throw TimeoutException()

        override fun captureOutput(
            timeout: Duration,
            maxBytes: Int,
        ): CapturedOutput = SandboxedProcessSupport.captureOutput(this, timeout, maxBytes, "Fake process")

        override fun destroy() {
            killed.set(true)
            exitFuture.complete(143)
        }

        override fun destroyForcibly(): Process {
            killed.set(true)
            exitFuture.complete(137)
            return this
        }

        override fun onExit(): CompletableFuture<Process> = exitFuture.thenApply { this }

        override fun close() {
            SandboxedProcessSupport.closeResources(closed, stdin, stdout, stderr, proxyChannel)
        }
    }

    @Test
    fun `close is idempotent and closes stdin stdout stderr and proxyChannel`() {
        val stdinCloses = AtomicInteger(0)
        val stdoutCloses = AtomicInteger(0)
        val stderrCloses = AtomicInteger(0)
        val proxyCloses = AtomicInteger(0)
        val proxy =
            object : SubprocessChannel {
                override val inputStream: InputStream = InputStream.nullInputStream()
                override val outputStream: OutputStream = OutputStream.nullOutputStream()

                override fun shutdownOutput() = Unit

                override fun close() {
                    proxyCloses.incrementAndGet()
                }
            }
        val stdin =
            object : OutputStream() {
                override fun write(b: Int) = Unit

                override fun close() {
                    stdinCloses.incrementAndGet()
                }
            }
        val stdout =
            object : InputStream() {
                override fun read(): Int = -1

                override fun close() {
                    stdoutCloses.incrementAndGet()
                }
            }
        val stderr =
            object : InputStream() {
                override fun read(): Int = -1

                override fun close() {
                    stderrCloses.incrementAndGet()
                }
            }
        val proc = FakeSandboxedProcess(stdin, stdout, stderr, proxy)
        proc.use {
            assertTrue(it.isAlive)
        }
        proc.close()
        assertEquals(1, stdinCloses.get())
        assertEquals(1, stdoutCloses.get())
        assertEquals(1, stderrCloses.get())
        assertEquals(1, proxyCloses.get())
    }

    @Test
    fun `captureOutput concurrently drains more than 64 KiB stdout and stderr without deadlock`() {
        val payloadSize = 128 * 1024
        val expectedOut = ByteArray(payloadSize) { 'O'.code.toByte() }
        val expectedErr = ByteArray(payloadSize) { 'E'.code.toByte() }

        val outPipeIn = PipedInputStream(4096)
        val outPipeOut = PipedOutputStream(outPipeIn)
        val errPipeIn = PipedInputStream(4096)
        val errPipeOut = PipedOutputStream(errPipeIn)
        val proc = FakeSandboxedProcess(ByteArrayOutputStream(), outPipeIn, errPipeIn)

        Thread.ofVirtual().start {
            outPipeOut.use { it.write(expectedOut) }
            errPipeOut.use { it.write(expectedErr) }
            proc.exitFuture.complete(0)
        }

        val captured = proc.captureOutput(Duration.ofSeconds(5))
        assertEquals(0, captured.exitCode)
        assertArrayEquals(expectedOut, captured.stdout)
        assertArrayEquals(expectedErr, captured.stderr)
        assertFalse(captured.stdoutTruncated)
        assertFalse(captured.stderrTruncated)
    }

    @Test
    fun `captureOutput enforces maxBytes cap while draining remaining bytes`() {
        val payload = ByteArray(100 * 1024) { 'X'.code.toByte() }
        val outPipeIn = PipedInputStream(4096)
        val outPipeOut = PipedOutputStream(outPipeIn)
        val errPipeIn = PipedInputStream(4096)
        val errPipeOut = PipedOutputStream(errPipeIn)
        val proc = FakeSandboxedProcess(ByteArrayOutputStream(), outPipeIn, errPipeIn)

        Thread.ofVirtual().start {
            outPipeOut.use { it.write(payload) }
            errPipeOut.use { it.write("warn".toByteArray()) }
            proc.exitFuture.complete(7)
        }

        val captured = proc.captureOutput(Duration.ofSeconds(5), maxBytes = 1024)
        assertEquals(7, captured.exitCode)
        assertEquals(1024, captured.stdout.size)
        assertTrue(captured.stdoutTruncated)
        assertEquals("warn", captured.stderr.toString(Charsets.UTF_8))
        assertFalse(captured.stderrTruncated)
    }

    @Test
    fun `captureOutput terminates process and closes streams on timeout`() {
        val stdinClosed = AtomicBoolean(false)
        val stdin =
            object : OutputStream() {
                override fun write(b: Int) = Unit

                override fun close() {
                    stdinClosed.set(true)
                }
            }
        val outPipeIn = PipedInputStream(1024)
        val outPipeOut = PipedOutputStream(outPipeIn)
        val errPipeIn = PipedInputStream(1024)
        val errPipeOut = PipedOutputStream(errPipeIn)
        val proc = FakeSandboxedProcess(stdin, outPipeIn, errPipeIn)

        try {
            assertThrows<TimeoutException> {
                proc.captureOutput(Duration.ofMillis(30))
            }
            assertTrue(proc.killed.get())
            assertTrue(stdinClosed.get())
        } finally {
            outPipeOut.close()
            errPipeOut.close()
        }
    }
}
