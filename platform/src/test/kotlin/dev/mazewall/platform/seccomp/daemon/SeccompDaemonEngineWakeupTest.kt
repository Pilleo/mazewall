package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.platform.daemon.DiagnosticSink
import dev.mazewall.platform.daemon.UnixListenDaemonState
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.socket.RealSocketManager
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.LockSupport
import kotlin.time.TimeSource

@EnabledOnOs(OS.LINUX)
class SeccompDaemonEngineWakeupTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `eventfd wakeup exits idle accept loop immediately without waiting for poll timeout`() {
        val native = LinuxNative.snapshot()
        val ready = CountDownLatch(1)
        val socketPath = tempDir.resolve("wakeup-accept.sock").toString()
        val engine = SeccompDaemonEngine(
            socketPath = socketPath,
            notifHandlerFactory = { _, _ -> error("unused") },
            engine = native,
            hooks = SeccompConnectionHooks(
                beforeReady = { ready.countDown() },
                diagnostics = DiagnosticSink.NOOP,
                liveness = DaemonLivenessConfig(enableEventfdWakeup = true),
            ),
        )
        val thread = Thread.ofPlatform().name("test-wakeup-accept").start { engine.run() }
        try {
            assertTrue(ready.await(5, TimeUnit.SECONDS))
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(30L))
            val mark = TimeSource.Monotonic.markNow()
            engine.triggerGlobalShutdown("test-wakeup")
            thread.join(2_000L)
            val elapsedMs = mark.elapsedNow().inWholeMilliseconds
            assertFalse(thread.isAlive)
            assertTrue(elapsedMs < 500L, "Expected immediate wakeup (<500ms), got ${elapsedMs}ms")
            assertEquals(UnixListenDaemonState.Terminated, engine.state)
            assertEquals(SeccompCleanupOutcome.Complete, engine.cleanupOutcome)
        } finally {
            engine.triggerGlobalShutdown("test-finally")
            thread.join(2_000L)
        }
    }

    @Test
    fun `parentPidfd readability shuts down accept loop immediately when watched process exits`() {
        val native = LinuxNative.snapshot()
        val watched = ProcessBuilder("/bin/sleep", "30").start()
        val pidfd =
            native.process
                .pidfdOpen(Pid(Math.toIntExact(watched.pid())), 0)
                .getFdOrThrow("watched pidfd", FileDescriptorRole.Pid)
        val ready = CountDownLatch(1)
        val socketPath = tempDir.resolve("wakeup-pidfd.sock").toString()
        val engine = SeccompDaemonEngine(
            socketPath = socketPath,
            notifHandlerFactory = { _, _ -> error("unused") },
            engine = native,
            hooks = SeccompConnectionHooks(
                beforeReady = { ready.countDown() },
                diagnostics = DiagnosticSink.NOOP,
                liveness = DaemonLivenessConfig(parentPidfd = pidfd, enableEventfdWakeup = true),
            ),
        )
        val thread = Thread.ofPlatform().name("test-wakeup-pidfd").start { engine.run() }
        try {
            assertTrue(ready.await(5, TimeUnit.SECONDS))
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(30L))
            val mark = TimeSource.Monotonic.markNow()
            watched.destroyForcibly()
            assertTrue(watched.waitFor(5, TimeUnit.SECONDS))
            thread.join(2_000L)
            val elapsedMs = mark.elapsedNow().inWholeMilliseconds
            assertFalse(thread.isAlive)
            assertTrue(elapsedMs < 500L, "Expected immediate parent-death shutdown (<500ms), got ${elapsedMs}ms")
            assertEquals(UnixListenDaemonState.Terminated, engine.state)
            assertEquals(SeccompCleanupOutcome.Complete, engine.cleanupOutcome)
        } finally {
            engine.triggerGlobalShutdown("test-finally")
            thread.join(2_000L)
            watched.destroyForcibly()
            watched.waitFor(5, TimeUnit.SECONDS)
            watched.inputStream.close()
            watched.outputStream.close()
            watched.errorStream.close()
            if (pidfd.isLiveForIo()) pidfd.close(native.fileSystem)
        }
    }

    @Test
    fun `eventfd wakeup exits active session reactor immediately on global shutdown`() {
        val native = LinuxNative.snapshot()
        val ready = CountDownLatch(1)
        val sessionStarted = CountDownLatch(1)
        val socketPath = tempDir.resolve("wakeup-session.sock").toString()
        val engine = SeccompDaemonEngine(
            socketPath = socketPath,
            notifHandlerFactory = { _, _ ->
                sessionStarted.countDown()
                noopNotifHandler()
            },
            engine = native,
            hooks = SeccompConnectionHooks(
                beforeReady = { ready.countDown() },
                diagnostics = DiagnosticSink.NOOP,
                liveness = DaemonLivenessConfig(enableEventfdWakeup = true),
            ),
        )
        val thread = Thread.ofPlatform().name("test-wakeup-session").start { engine.run() }
        var client: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        val (dummyA, dummyB) = SeqpacketSocket.createStreamPair(native)
        try {
            assertTrue(ready.await(5, TimeUnit.SECONDS))
            val connected = RealSocketManager.connect(socketPath)
            client = connected
            assertTrue(RealSocketManager.sendDescriptor(connected, dummyA))
            val ackByte = readOneByte(native, connected)
            assertEquals(0xAC.toByte(), ackByte)
            assertTrue(sessionStarted.await(5, TimeUnit.SECONDS))
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(30L))
            val mark = TimeSource.Monotonic.markNow()
            engine.triggerGlobalShutdown("session-wakeup")
            thread.join(2_000L)
            val elapsedMs = mark.elapsedNow().inWholeMilliseconds
            assertFalse(thread.isAlive)
            assertTrue(elapsedMs < 500L, "Expected immediate session wakeup (<500ms), got ${elapsedMs}ms")
            assertEquals(SeccompCleanupOutcome.Complete, engine.cleanupOutcome)
        } finally {
            engine.triggerGlobalShutdown("test-finally")
            thread.join(2_000L)
            client?.let { if (it.isLiveForIo()) it.close(native.fileSystem) }
            if (dummyA.isLiveForIo()) dummyA.close(native.fileSystem)
            if (dummyB.isLiveForIo()) dummyB.close(native.fileSystem)
        }
    }

    private fun readOneByte(
        native: dev.mazewall.platform.engine.NativeEngine,
        fd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): Byte =
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(1L)
            val read = native.memory.read(fd, buf, 1L).getOrThrow("read handshake ack")
            assertEquals(1L, read)
            buf.readByte(0L)
        }

    private fun noopNotifHandler(): SeccompNotifHandler =
        object : SeccompNotifHandler {
            context(arena: NativeArena)
            override fun beginNotification(
                notif: ManagedSegment,
                resp: ManagedSegment,
                listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                deadline: Deadline,
            ): NotificationWork = error("No notifications expected")
        }
}
