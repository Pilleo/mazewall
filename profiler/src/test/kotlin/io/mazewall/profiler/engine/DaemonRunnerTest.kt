package io.mazewall.profiler.internal.engine
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.*
import io.mazewall.platform.syscall.*
import io.mazewall.profiler.*
import io.mazewall.profiler.api.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.StringReader
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DaemonRunnerTest {
    @Test
    fun `missing socket argument exits without constructing an engine`() {
        val exits = mutableListOf<Int>()
        var constructed = false
        val runner = RealDaemonRunner(
            exitFn = exits::add,
            engineFactory = {
                constructed = true
                error("engine must not be constructed")
            },
        )

        runner.runDaemon(emptyArray())

        assertEquals(listOf(1), exits)
        assertTrue(!constructed)
    }

    @Test
    fun `runner drains stdin until EOF and removes its shutdown hook without exiting 0 from stdin monitor`() {
        val exits = mutableListOf<Int>()
        val added = mutableListOf<Thread>()
        val removed = mutableListOf<Thread>()
        val engine = ProfilerDaemonEngine("/tmp/unused.sock")
        val stdinBytes = java.io.PipedInputStream()
        val stdinWriter = java.io.PipedOutputStream(stdinBytes)
        val runner = RealDaemonRunner(
            exitFn = exits::add,
            stdinReader = stdinBytes.reader(),
            engineFactory = { engine },
            registerShutdownHook = added::add,
            removeShutdownHook = removed::add,
        )

        val runnerThread = Thread { runner.runDaemon(arrayOf("/tmp/unused.sock")) }
        runnerThread.start()
        stdinWriter.write("keep-alive\n".toByteArray())
        stdinWriter.flush()
        // Wait for hook registration; non-EOF bytes must not trigger exitFn(0).
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
        while (added.isEmpty() && System.nanoTime() < deadline) {
            Thread.onSpinWait()
        }
        assertEquals(emptyList<Int>(), exits)
        stdinWriter.close()
        engine.triggerGlobalShutdown("test")
        runnerThread.join(2_000)
        assertTrue(!runnerThread.isAlive)
        assertTrue(exits.none { it == 0 })
        assertEquals(1, added.size)
        assertEquals(added, removed)
    }

    @Test
    fun `runner exits non-zero when engine run throws`() {
        val exits = mutableListOf<Int>()
        val added = mutableListOf<Thread>()
        val removed = mutableListOf<Thread>()
        val runner = RealDaemonRunner(
            exitFn = exits::add,
            stdinReader = StringReader(""),
            engineFactory = {
                throw IllegalStateException("startup boom")
            },
            registerShutdownHook = added::add,
            removeShutdownHook = removed::add,
        )

        org.junit.jupiter.api.assertThrows<IllegalStateException> {
            runner.runDaemon(arrayOf("/tmp/unused.sock"))
        }
        assertTrue(added.isEmpty())
        assertTrue(removed.isEmpty())
    }

    @Test
    fun `invalid test-supervisor args exit non-zero without constructing an engine`() {
        val exits = mutableListOf<Int>()
        var constructed = false
        val runner =
            RealDaemonRunner(
                exitFn = exits::add,
                engineFactory = {
                    constructed = true
                    error("engine must not be constructed")
                },
            )

        runner.runDaemon(arrayOf("--test-supervisor"))
        runner.runDaemon(arrayOf("--test-supervisor", "/tmp/legacy.sock"))
        runner.runDaemon(arrayOf("--test-supervisor", "--fd3", "extra"))

        assertEquals(listOf(1, 1, 1), exits)
        assertTrue(!constructed)
    }

    @Test
    fun `verifyPreExecReadOnlyLandlock accepts NNP=1 with EACCES and fails closed otherwise`() {
        // Happy path: NNP=1 and open("/proc/self/comm", O_WRONLY|O_CLOEXEC) -> EACCES
        val happy =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(1L) else LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EACCES, rawValue = -1L) }
            }
        RealDaemonRunner.verifyPreExecReadOnlyLandlock(happy)

        // NNP=0 fails closed
        val nnpZero =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(0L) else LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EACCES, rawValue = -1L) }
            }
        assertThrows<IllegalStateException> { RealDaemonRunner.verifyPreExecReadOnlyLandlock(nnpZero) }

        // NNP error fails closed
        val nnpError =
            MockNativeEngine().apply {
                process.onPrctl = { LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, rawValue = -1L) }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EACCES, rawValue = -1L) }
            }
        assertThrows<IllegalStateException> { RealDaemonRunner.verifyPreExecReadOnlyLandlock(nnpError) }

        // Unexpected Success(fd) closes fd and fails closed
        val closedFds = mutableListOf<Int>()
        val openSucceeded =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(1L) else LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(42L) }
                fileSystem.onClose = { fd ->
                    closedFds.add(fd.value)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        assertThrows<IllegalStateException> { RealDaemonRunner.verifyPreExecReadOnlyLandlock(openSucceeded) }
        assertEquals(listOf(42), closedFds)

        // Non-EACCES errno (e.g. ENOENT / EPERM) fails closed
        for (errno in listOf(NativeConstants.ENOENT, NativeConstants.EPERM)) {
            val wrongErrno =
                MockNativeEngine().apply {
                    process.onPrctl = { cmd ->
                        if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(1L) else LinuxNative.SyscallResult.Success(0L)
                    }
                    fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(errno, rawValue = -1L) }
                }
            assertThrows<IllegalStateException> { RealDaemonRunner.verifyPreExecReadOnlyLandlock(wrongErrno) }
        }
    }
}
