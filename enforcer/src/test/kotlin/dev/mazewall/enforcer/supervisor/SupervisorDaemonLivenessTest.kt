package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.platform.daemon.UnixListenDaemonState
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.seccomp.daemon.DaemonLivenessConfig
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.platform.subprocess.ParentPidfd
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.LockSupport
import kotlin.time.TimeSource

@EnabledOnOs(OS.LINUX)
class SupervisorDaemonLivenessTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `SupervisorDaemonEngine with eventfd and parentPidfd shuts down immediately on owner death`() {
        val native = LinuxNative.snapshot()
        val watched = ProcessBuilder("/bin/sleep", "30").start()
        val pidfd =
            native.process
                .pidfdOpen(Pid(Math.toIntExact(watched.pid())), 0)
                .getFdOrThrow("watched pidfd", FileDescriptorRole.Pid)
        val socketPath = tempDir.resolve("sup-liveness.sock")
        val engine = SupervisorDaemonEngine(
            socketPath = socketPath.toString(),
            engine = native,
            socketHelpers = noopHelperPool(),
            liveness = DaemonLivenessConfig(parentPidfd = pidfd, enableEventfdWakeup = true),
        )
        val thread = Thread.ofPlatform().name("test-sup-liveness").start { engine.run() }
        try {
            val waitDeadline = TimeSource.Monotonic.markNow()
            while (!Files.exists(socketPath) && waitDeadline.elapsedNow().inWholeMilliseconds < 5_000L) {
                Thread.onSpinWait()
            }
            assertTrue(Files.exists(socketPath), "Supervisor socket was not created")
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(30L))
            val killMark = TimeSource.Monotonic.markNow()
            watched.destroyForcibly()
            assertTrue(watched.waitFor(5, TimeUnit.SECONDS))
            thread.join(2_000L)
            val elapsedMs = killMark.elapsedNow().inWholeMilliseconds
            assertFalse(thread.isAlive)
            assertTrue(elapsedMs < 500L, "Expected immediate supervisor shutdown (<500ms), got ${elapsedMs}ms")
            assertEquals(UnixListenDaemonState.Terminated, engine.state)
            assertEquals(SeccompCleanupOutcome.Complete, engine.cleanupOutcome)
        } finally {
            engine.triggerGlobalShutdown("test-finally")
            thread.join(2_000L)
            engine.retire()
            cleanupWatched(watched)
            if (pidfd.isLiveForIo()) pidfd.close(native.fileSystem)
        }
    }

    @Test
    fun `ConfinedHelperChannel uses ownerPidfd to abort immediately when owner exits`() {
        val native = LinuxNative.snapshot()
        val watched = ProcessBuilder("/bin/sleep", "30").start()
        val pidfd =
            native.process
                .pidfdOpen(Pid(Math.toIntExact(watched.pid())), 0)
                .getFdOrThrow("watched pidfd", FileDescriptorRole.Pid)
        val (sockA, sockB) = SeqpacketSocket.createStreamPair(native)
        try {
            assertTrue(ParentPidfd.isParentAlive(native, pidfd))
            val channel = ConfinedHelperChannel(
                native = native,
                socket = sockA,
                cancelled = { false },
                healthy = { ParentPidfd.isParentAlive(native, pidfd) },
                ownerPidfd = pidfd,
            )
            watched.destroyForcibly()
            assertTrue(watched.waitFor(5, TimeUnit.SECONDS))
            assertFalse(ParentPidfd.isParentAlive(native, pidfd))
            val deadline = ConfinedDeadline.mint(native) { TimeUnit.SECONDS.toNanos(2) }
            val failure = assertThrows<IOException> {
                channel.pollObservationInput(deadline)
            }
            assertTrue(
                failure.message?.contains("Confined helper") == true,
                "Unexpected failure message: ${failure.message}",
            )
        } finally {
            cleanupWatched(watched)
            if (sockA.isLiveForIo()) sockA.close(native.fileSystem)
            if (sockB.isLiveForIo()) sockB.close(native.fileSystem)
            if (pidfd.isLiveForIo()) pidfd.close(native.fileSystem)
        }
    }

    private fun cleanupWatched(watched: Process) {
        watched.destroyForcibly()
        watched.waitFor(5, TimeUnit.SECONDS)
        watched.inputStream.close()
        watched.outputStream.close()
        watched.errorStream.close()
    }

    private fun noopHelperPool(): SocketHelperPool =
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = SocketHelperResult.Connected

                override fun retire() = Unit
            }
        }
}
