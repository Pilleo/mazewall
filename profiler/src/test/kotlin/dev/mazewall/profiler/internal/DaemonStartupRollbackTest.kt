package dev.mazewall.profiler.internal

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockProcess
import dev.mazewall.enforcer.api.MockProcessLauncher
import dev.mazewall.enforcer.api.MockSocketManager
import dev.mazewall.platform.engine.LinuxNative
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit

/** Direct rollback tests for [ProfilerDaemonManager]; supervisor rollback lives in `:enforcer`. */
class DaemonStartupRollbackTest {
    @Test
    fun `failed provisional rollback blocks replacement and stop retries retirement`() {
        val launchFailure = IOException("launch failed")
        var starts = 0
        var deletes = 0
        var cleanupFails = true
        val launcher = object : MockProcessLauncher() {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
            ): Process {
                starts++
                throw launchFailure
            }

            override fun deleteIfExists(path: Path): Boolean {
                deletes++
                if (cleanupFails) throw IOException("endpoint still owned")
                return true
            }
        }
        val manager = ProfilerDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        assertSame(launchFailure, assertThrows(IOException::class.java) { manager.getOrSpawnSharedDaemon() })
        assertThrows(IOException::class.java) { manager.getOrSpawnSharedDaemon() }
        assertEquals(1, starts, "Replacement must not launch before provisional retirement succeeds")
        assertThrows(IOException::class.java) { manager.stop() }
        assertEquals(6, deletes, "Start and stop must retry the retained endpoint")
        cleanupFails = false
        manager.stop()
        assertEquals(8, deletes)
        manager.stop()
        assertEquals(8, deletes, "Successful retirement is not repeated")
        assertSame(launchFailure, assertThrows(IOException::class.java) { manager.getOrSpawnSharedDaemon() })
        assertEquals(2, starts, "Replacement is allowed after retirement")
        manager.stop()
    }

    @Test
    fun `fatal rollback failure dominates ordinary launch failure`() {
        val launchFailure = IOException("launch failed")
        val fatal = LinkageError("fatal socket retirement")
        val directoryFailure = IOException("directory retirement")
        var deletes = 0
        val launcher = object : MockProcessLauncher() {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
            ): Process = throw launchFailure

            override fun deleteIfExists(path: Path): Boolean =
                when (++deletes) {
                    1 -> throw fatal
                    2 -> throw directoryFailure
                    else -> true
                }
        }
        val manager = ProfilerDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        val observed = assertThrows(LinkageError::class.java) { manager.getOrSpawnSharedDaemon() }
        assertSame(fatal, observed)
        assertTrue(observed.suppressed.any { it === launchFailure })
        assertTrue(observed.suppressed.any { it === directoryFailure })
        assertEquals(2, deletes, "Fatal socket failure must not skip directory retirement")
        manager.stop()
        assertEquals(4, deletes, "Fatal rollback retains its provisional owner")
    }

    @Test
    fun `readiness failure retains unreaped child until retry retirement succeeds`() {
        var cleanupFails = true
        var destroys = 0
        var starts = 0
        var deletes = 0
        val process = object : MockProcess(123, "not ready\n") {
            override fun destroyForcibly(): Process {
                destroys++
                if (cleanupFails) throw IOException("child still owned")
                return super.destroyForcibly()
            }

            override fun waitFor(
                timeout: Long,
                unit: TimeUnit,
            ): Boolean = !isAlive
        }
        val launcher = object : MockProcessLauncher(process) {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
            ): Process {
                starts++
                return process
            }

            override fun deleteIfExists(path: Path): Boolean {
                deletes++
                return true
            }
        }
        val manager = ProfilerDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        assertThrows(IllegalStateException::class.java) { manager.getOrSpawnSharedDaemon() }
        assertTrue(process.isAlive)
        assertTrue(launcher.shutdownHooks.isEmpty())
        assertEquals(2, deletes, "Other releases must still be attempted")
        assertThrows(IOException::class.java) { manager.getOrSpawnSharedDaemon() }
        assertEquals(1, starts)
        cleanupFails = false
        manager.stop()
        assertFalse(process.isAlive)
        assertEquals(3, destroys)
        assertEquals(2, deletes, "Already retired endpoint is not touched again")
    }

    @Test
    fun `fatal cleanup dominates readiness failure after all other resources retire`() {
        val fatal = LinkageError("fatal process destruction")
        var destroys = 0
        var deletes = 0
        val process = object : MockProcess(123, "not ready\n") {
            override fun destroyForcibly(): Process {
                destroys++
                setAlive(false)
                throw fatal
            }
        }
        val launcher = object : MockProcessLauncher(process) {
            override fun deleteIfExists(path: Path): Boolean {
                deletes++
                return true
            }
        }
        val manager = ProfilerDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        assertSame(fatal, assertThrows(LinkageError::class.java) { manager.getOrSpawnSharedDaemon() })
        assertTrue(fatal.suppressed.any { it is IllegalStateException && it.message!!.contains("readiness") })
        assertFalse(process.isAlive)
        assertTrue(launcher.shutdownHooks.isEmpty())
        assertEquals(2, deletes)
        manager.stop()
        assertEquals(1, destroys, "Confirmed reaping is not repeated after fatal destruction failure")
    }

    @Test
    fun `failed dead-profiler retirement remains owned until retry succeeds`() {
        val sentinel = dev.mazewall.profiler.internal.engine.DAEMON_READY_SENTINEL
        val first = MockProcess(123, "$sentinel\n")
        val second = MockProcess(124, "$sentinel\n")
        var starts = 0
        var deletes = 0
        val launcher = object : MockProcessLauncher(first) {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
            ): Process = if (starts++ == 0) first else second

            override fun deleteIfExists(path: Path): Boolean {
                if (++deletes == 1) throw IOException("transient endpoint cleanup")
                return true
            }
        }
        val manager = ProfilerDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        manager.getOrSpawnSharedDaemon()
        first.setAlive(false)
        assertThrows(IOException::class.java) { manager.getOrSpawnSharedDaemon() }
        assertEquals(1, starts)
        try {
            assertSame(second, manager.getOrSpawnSharedDaemon().daemonProcess)
            assertEquals(4, deletes)
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `ptracer hook and readiness failures roll back each acquired resource`() {
        for (stage in listOf("ptracer", "hook", "readiness")) {
            val sentinel = dev.mazewall.profiler.internal.engine.DAEMON_READY_SENTINEL
            val process = MockProcess(123, if (stage == "readiness") "not ready\n" else "$sentinel\n")
            val deleted = mutableListOf<Path>()
            val launcher = object : MockProcessLauncher(process) {
                override fun addShutdownHook(hook: Thread) {
                    if (stage == "hook") throw SecurityException("hook refused")
                    super.addShutdownHook(hook)
                }

                override fun deleteIfExists(path: Path): Boolean = deleted.add(path)
            }
            val engine = MockNativeEngine()
            if (stage == "ptracer") engine.process.prctlResult = LinuxNative.SyscallResult.Error(13, -1L)
            val manager = ProfilerDaemonManager(engine, MockSocketManager(), launcher)
            assertTimeoutPreemptively(Duration.ofSeconds(3)) {
                assertThrows(Exception::class.java) { manager.getOrSpawnSharedDaemon() }
            }
            assertFalse(process.isAlive, "$stage leaked child")
            assertTrue(launcher.shutdownHooks.isEmpty(), "$stage leaked hook")
            assertEquals(2, deleted.size, "$stage leaked endpoint")
        }
    }

    @Test
    fun `dead profiler resources retire before replacement launch`() {
        val sentinel = dev.mazewall.profiler.internal.engine.DAEMON_READY_SENTINEL
        val first = MockProcess(123, "$sentinel\n")
        val second = MockProcess(124, "$sentinel\n")
        val deleted = mutableListOf<Path>()
        val launcher = object : MockProcessLauncher(first) {
            var starts = 0

            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
            ): Process {
                if (starts++ > 0) {
                    assertTrue(shutdownHooks.isEmpty(), "Old hook must retire before spawning")
                    assertEquals(2, deleted.size, "Old endpoint must retire before spawning")
                    return second
                }
                return first
            }

            override fun deleteIfExists(path: Path): Boolean = deleted.add(path)
        }
        val manager = ProfilerDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        manager.getOrSpawnSharedDaemon()
        first.setAlive(false)
        try {
            assertSame(second, manager.getOrSpawnSharedDaemon().daemonProcess)
            assertEquals(1, launcher.shutdownHooks.size)
        } finally {
            manager.stop()
        }
        assertTrue(launcher.shutdownHooks.isEmpty())
        assertFalse(second.isAlive)
    }

    @Test
    fun `launch failure retires endpoint`() {
        val deleted = mutableListOf<Path>()
        val failure = IOException("launch failed")
        val launcher = object : MockProcessLauncher() {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
            ): Process = throw failure

            override fun deleteIfExists(path: Path): Boolean = deleted.add(path)
        }
        val manager = ProfilerDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        assertSame(failure, assertThrows(IOException::class.java) { manager.getOrSpawnSharedDaemon() })
        assertEquals(2, deleted.size, "Both socket path and acquired directory must be retired")
        assertEquals(Path.of("/tmp/mock-dir"), deleted.last())
        assertTrue(launcher.shutdownHooks.isEmpty())
    }
}
