@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.internal.testing

import io.mazewall.ffi.memory.writeByte
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeShort
import io.mazewall.platform.fd.close
import io.mazewall.testing.api.TestProfiler
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.ArrayDeque

class TestSupervisorLauncherTest {
    @Test
    fun `startInputStreamPump detects daemon ready sentinel and caps diagnostic ring`() {
        val lock = Any()
        val lines = ArrayDeque<String>()
        val payload =
            buildString {
                repeat(70) { idx -> append("line-$idx\n") }
                append(TestSupervisorDaemonMain.DAEMON_READY_SENTINEL).append('\n')
                append("after-ready\n")
            }
        val pump = TestSupervisorLauncher.startInputStreamPump(ByteArrayInputStream(payload.toByteArray(StandardCharsets.UTF_8)), lock, lines)
        pump.thread.join(2_000L)
        assertTrue(pump.readinessObserved.get())
        assertEquals(0L, pump.ready.count)
        assertEquals(64, lines.size)
        assertEquals("after-ready", lines.last)
        TestSupervisorLauncher.awaitReadyOrThrow(
            isAlive = { true },
            exitCode = { 0 },
            pump = pump,
            diagLock = lock,
            diagLines = lines,
        )
    }

    @Test
    fun `startInputStreamPump handles EOF and IOException cleanly without marking ready`() {
        val lock = Any()
        val lines = ArrayDeque<String>()
        val eofPump = TestSupervisorLauncher.startInputStreamPump(ByteArrayInputStream("boot failed\n".toByteArray(StandardCharsets.UTF_8)), lock, lines)
        eofPump.thread.join(2_000L)
        assertFalse(eofPump.readinessObserved.get())
        assertEquals(0L, eofPump.ready.count)
        val deadErr =
            assertThrows(IllegalStateException::class.java) {
                TestSupervisorLauncher.awaitReadyOrThrow(
                    isAlive = { false },
                    exitCode = { 42 },
                    pump = eofPump,
                    diagLock = lock,
                    diagLines = lines,
                )
            }
        assertTrue(deadErr.message.orEmpty().contains("exitCode=42"))
        assertTrue(deadErr.message.orEmpty().contains("boot failed"))

        val aliveErr =
            assertThrows(IllegalStateException::class.java) {
                TestSupervisorLauncher.awaitReadyOrThrow(
                    isAlive = { true },
                    exitCode = { 0 },
                    pump = eofPump,
                    diagLock = lock,
                    diagLines = lines,
                )
            }
        assertTrue(aliveErr.message.orEmpty().contains("still alive"))

        val ioPump = TestSupervisorLauncher.startInputStreamPump(failingInputStream(), lock, lines)
        ioPump.thread.join(2_000L)
        assertFalse(ioPump.readinessObserved.get())
        assertEquals(0L, ioPump.ready.count)
    }

    @Test
    fun `startStderrPump collects lines and ignores IOException on stream close`() {
        val lock = Any()
        val lines = ArrayDeque<String>()
        val errThread = TestSupervisorLauncher.startStderrPump(ByteArrayInputStream("warn-1\nwarn-2\n".toByteArray(StandardCharsets.UTF_8)), lock, lines)
        errThread.join(2_000L)
        assertEquals(listOf("warn-1", "warn-2"), lines.toList())

        val failThread = TestSupervisorLauncher.startStderrPump(failingInputStream(), lock, lines)
        failThread.join(2_000L)
        assertEquals(2, lines.size)
    }

    @Test
    fun `isBpfOnlyDaemonOptInEnabled matches exact true string only`() {
        val prev = System.getProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP)
        try {
            System.clearProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP)
            assertFalse(TestProfilerRuntime.isBpfOnlyDaemonOptInEnabled())
            System.setProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP, "false")
            assertFalse(TestProfilerRuntime.isBpfOnlyDaemonOptInEnabled())
            System.setProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP, "TRUE")
            assertFalse(TestProfilerRuntime.isBpfOnlyDaemonOptInEnabled())
            System.setProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP, "true")
            assertTrue(TestProfilerRuntime.isBpfOnlyDaemonOptInEnabled())
        } finally {
            if (prev == null) {
                System.clearProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP)
            } else {
                System.setProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP, prev)
            }
        }
    }

    @Test
    fun `isLinuxOs and skipOrFalse honor TestProfiler runtime environment`() {
        val expectedLinux =
            System
                .getProperty("os.name")
                .orEmpty()
                .lowercase(java.util.Locale.ROOT)
                .contains("linux")
        assertEquals(expectedLinux, TestSupervisorLauncher.isLinuxOs())
        assertThrows(org.opentest4j.TestAbortedException::class.java) {
            TestSupervisorLauncher.skipOrFalse("unsupported")
        }
        assertEquals(0L, TestProfiler.currentScopeId())
    }

    @Test
    fun `TestProfilerHandshakeWire sends hello and validates READY_ACK over unix stream pair`() {
        val native =
            io.mazewall.platform.engine.LinuxNative
                .snapshot()
        val (parentSock, childSock) =
            io.mazewall.ffi.networking.SeqpacketSocket
                .createStreamPair(native)
        try {
            val childThread =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .start {
                        io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                            val pfd = arena.allocate(io.mazewall.ffi.Layouts.POLLFD_SIZE, 8L)
                            pfd.writeInt(io.mazewall.ffi.Layouts.POLLFD_FD_OFFSET, childSock.value)
                            val buf = arena.allocate(TestSupervisorProtocol.HELLO_SIZE_BYTES.toLong())
                            io.mazewall.platform.socket.SocketIo
                                .readFully(
                                    native.memory,
                                    childSock,
                                    buf,
                                    TestSupervisorProtocol.HELLO_SIZE_BYTES.toLong(),
                                    io.mazewall.platform.lifecycle.Deadline
                                        .afterMillis(2_000L),
                                ) { timeoutMs ->
                                    pfd.writeShort(io.mazewall.ffi.Layouts.POLLFD_EVENTS_OFFSET, io.mazewall.ffi.NativeConstants.POLLIN)
                                    pfd.writeShort(io.mazewall.ffi.Layouts.POLLFD_REVENTS_OFFSET, 0)
                                    native.raw.poll(pfd, 1L, timeoutMs)
                                }.getOrThrow("read hello")
                            val raw = ByteArray(TestSupervisorProtocol.HELLO_SIZE_BYTES)
                            io.mazewall.ffi.memory.ManagedSegment
                                .copy(buf, 0L, raw, 0, raw.size)
                            val hello = TestSupervisorProtocol.decodeHello(raw)
                            assertEquals(11, hello.inspectorTid)
                            assertEquals(22, hello.samplerTid)
                            assertEquals(33, hello.jimageFd)
                            val ack = arena.allocate(1L)
                            ack.writeByte(0L, TestSupervisorProtocol.READY_ACK_BYTE)
                            io.mazewall.platform.socket.SocketIo
                                .writeFully(native.memory, childSock, ack, 1L)
                                .getOrThrow("write ack")
                        }
                    }
            TestProfilerHandshakeWire.sendHello(native, parentSock, inspectorTid = 11, samplerTid = 22, jimageFd = 33)
            TestProfilerHandshakeWire.awaitReadyAck(native, parentSock)
            childThread.join(2_000L)
            assertFalse(childThread.isAlive)
        } finally {
            io.mazewall.platform.fd.ResourceRetirement().apply {
                attempt {
                    if (childSock.isLiveForIo()) {
                        childSock.close(native.fileSystem)
                    }
                }
                attempt {
                    if (parentSock.isLiveForIo()) {
                        parentSock.close(native.fileSystem)
                    }
                }
                finish()
            }
        }
    }

    private fun failingInputStream(): InputStream =
        object : InputStream() {
            override fun read(): Int = throw IOException("simulated close")
        }
}
