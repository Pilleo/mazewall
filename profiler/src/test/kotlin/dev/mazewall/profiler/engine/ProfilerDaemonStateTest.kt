package dev.mazewall.profiler.internal.engine
import dev.mazewall.platform.daemon.UnixListenDaemonState
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.*
import dev.mazewall.profiler.api.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class ProfilerDaemonStateTest {
    @Test
    fun `active listen state keeps socketPath`() {
        val serverFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(123)
        val listening = UnixListenDaemonState.Uninitialized.listening(serverFd, "/tmp/test.sock")
        val active = listening.active()
        assertEquals(serverFd, active.serverFd)
        assertEquals("/tmp/test.sock", active.socketPath)
    }

    @Test
    fun `profiler engine state is the shared delegate state`() {
        val engine = ProfilerDaemonEngine(socketPath = "/tmp/profiler-shared-state.sock")
        assertSame(engine.state, UnixListenDaemonState.Uninitialized)
        engine.triggerGlobalShutdown("unit")
        assertTrue(engine.state is UnixListenDaemonState.ShuttingDown)
    }
}
