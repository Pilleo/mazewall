package io.mazewall.platform.subprocess

import io.mazewall.ffi.networking.SeqpacketSocket
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.close
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS

@EnabledOnOs(OS.LINUX)
class InheritedFdChildProcessTest {
    @Test
    fun `stream socketpair round-trips bytes`() {
        val engine = LinuxNative.snapshot()
        val (a, b) = SeqpacketSocket.createStreamPair(engine)
        try {
            val payload = "hello-stream".encodeToByteArray()
            SeqpacketSocket.writePacket(engine, a, payload)
            val received = SeqpacketSocket.recvPacket(engine, b, 64, maxFds = 0, rejectAnyAncillary = true)
            assertNotNull(received)
            assertEquals("hello-stream", received!!.payload.decodeToString())
        } finally {
            a.close(engine.fileSystem)
            b.close(engine.fileSystem)
        }
    }

    @Test
    fun `ParentPidfd pins current parent and reports alive`() {
        val engine = LinuxNative.snapshot()
        val pinned = ParentPidfd.pinCurrentParent(engine)
        try {
            assertTrue(pinned.pid > 0)
            assertTrue(pinned.isAlive(engine))
        } finally {
            pinned.close(engine)
        }
    }

    @Test
    fun `spawnSeqpacket launches child, signals kill, and reaps exit`() {
        val engine = LinuxNative.snapshot()
        val poller = SubprocessEpollPoller.shared()
        val child =
            InheritedFdChildProcess.spawnSeqpacket(
                engine = engine,
                poller = poller,
                spec =
                    InheritedChildLaunchSpec(
                        executablePath = "/bin/sleep",
                        argv = listOf("/bin/sleep", "30"),
                        stderr = ChildStdio.Pipe,
                    ),
            )
        try {
            assertTrue(child.pid > 0)
            assertTrue(child.isAlive())
            child.signalKill()
            val exitCode = child.awaitExit(5_000L)
            assertNotNull(exitCode)
            assertEquals(137, exitCode)
        } finally {
            child.closeAllStreams()
        }
    }

    @Test
    fun `spawnStream launches child, signals kill, and reaps exit`() {
        val engine = LinuxNative.snapshot()
        val poller = SubprocessEpollPoller.shared()
        val child =
            InheritedFdChildProcess.spawnStream(
                engine = engine,
                poller = poller,
                spec =
                    InheritedChildLaunchSpec(
                        executablePath = "/bin/sleep",
                        argv = listOf("/bin/sleep", "30"),
                        stdout = ChildStdio.Pipe,
                    ),
            )
        try {
            assertTrue(child.pid > 0)
            assertTrue(child.isAlive())
            child.signalKill()
            val exitCode = child.awaitExit(5_000L)
            assertNotNull(exitCode)
            assertEquals(137, exitCode)
        } finally {
            child.closeAllStreams()
        }
    }

    companion object {
        @JvmStatic
        @AfterAll
        fun closeSharedPoller() {
            SubprocessEpollPoller.closeSharedIfInitialized()
        }
    }
}
