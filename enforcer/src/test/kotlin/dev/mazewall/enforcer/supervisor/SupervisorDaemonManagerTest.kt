package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockProcess
import dev.mazewall.enforcer.api.MockProcessLauncher
import dev.mazewall.enforcer.api.MockSocketManager
import dev.mazewall.enforcer.api.execution.DrainReport
import dev.mazewall.enforcer.api.execution.ManagedRuntime
import dev.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus
import dev.mazewall.enforcer.diagnostics.DiagnosticEventListener
import dev.mazewall.enforcer.diagnostics.MazewallEvents
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.seccomp.SeccompInstallationState
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.file.Path
import java.nio.file.attribute.FileAttribute
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame

class SupervisorDaemonManagerTest {
    @Test
    fun `default shutdown transport remains bound to lifecycle owner`() {
        val owner = MockNativeEngine()
        val ownedOpens = AtomicInteger()
        val ownedCloses = AtomicInteger()
        owner.networking.onSocket = { _, _, _ ->
            ownedOpens.incrementAndGet()
            LinuxNative.SyscallResult.Success(1000L)
        }
        owner.fileSystem.onClose = {
            ownedCloses.incrementAndGet()
            LinuxNative.SyscallResult.Success(0L)
        }
        val manager = SupervisorDaemonManager(
            engine = owner,
            processLauncher = MockProcessLauncher(MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")),
        )
        val foreignCalls = AtomicInteger()
        val foreign = MockNativeEngine().apply {
            networking.onSocket = { _, _, _ ->
                foreignCalls.incrementAndGet()
                LinuxNative.SyscallResult.Error(13, -1L)
            }
        }
        try {
            manager.getOrSpawnSharedDaemon()
            LinuxNative.setEngine(foreign)
            manager.stop()
            assertEquals(0, foreignCalls.get())
            assertEquals(1, ownedOpens.get())
            assertEquals(1, ownedCloses.get())
        } finally {
            manager.stop()
            LinuxNative.resetToDefault()
        }
    }

    @Test
    fun `default lifecycle owner survives global replacement before startup`() {
        val owner = MockNativeEngine()
        LinuxNative.setEngine(owner)
        val manager = SupervisorDaemonManager(
            socketManager = MockSocketManager(),
            processLauncher = MockProcessLauncher(MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")),
        )
        val foreignCalls = AtomicInteger()
        LinuxNative.setEngine(
            MockNativeEngine().apply {
            process.onPrctl = {
                foreignCalls.incrementAndGet()
                LinuxNative.SyscallResult.Error(1, -1L)
            }
        },
        )
        try {
            assertEquals(9999L, manager.getOrSpawnSharedDaemon().daemonProcess.pid())
            manager.stop()
            assertEquals(0, foreignCalls.get())
        } finally {
            manager.stop()
            LinuxNative.resetToDefault()
        }
    }

    @Test
    fun `cached daemon reacquires ptrace authority after another daemon took it`() {
        val engine = MockNativeEngine()
        val launcher = MockProcessLauncher(MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n"))
        val manager = SupervisorDaemonManager(engine, MockSocketManager(), launcher)
        var ptracer = 0L
        engine.process.onPrctl = { command ->
            if (command is dev.mazewall.platform.syscall.PrctlCommand.SetPtracer) ptracer = command.tracerPid
            LinuxNative.SyscallResult.Success(0L)
        }
        try {
            val original = manager.getOrSpawnSharedDaemon()
            dev.mazewall.platform.process.DaemonPtracer
                .authorize(engine, MockProcess(12345L))
            val reused = manager.getOrSpawnSharedDaemon()
            assertEquals(original, reused)
            assertEquals(9999L, ptracer, "cached supervisor must regain authority before use")
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `cached daemon is not returned when restoring ptrace authority fails`() {
        val engine = MockNativeEngine()
        val launcher = MockProcessLauncher(MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n"))
        val manager = SupervisorDaemonManager(engine, MockSocketManager(), launcher)
        manager.getOrSpawnSharedDaemon()
        dev.mazewall.platform.process.DaemonPtracer
            .authorize(engine, MockProcess(12345L))
        engine.process.onPrctl = { LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L) }
        try {
            val failure = assertThrows<dev.mazewall.platform.engine.NativeSyscallException> { manager.getOrSpawnSharedDaemon() }
            assertTrue(failure.message!!.contains("errno=1"))
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `cached daemon authorizes supplied caller authority without using lifecycle backend`() {
        val owner = MockNativeEngine()
        val launcher = MockProcessLauncher(MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n"))
        val manager = SupervisorDaemonManager(owner, MockSocketManager(), launcher)
        val caller = MockNativeEngine()
        var authorized = 0L
        caller.process.onPrctl = { command ->
            if (command is dev.mazewall.platform.syscall.PrctlCommand.SetPtracer) authorized = command.tracerPid
            LinuxNative.SyscallResult.Success(0L)
        }
        try {
            val original = manager.getOrSpawnSharedDaemon()
            owner.process.onPrctl = { LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L) }
            val reused = manager.getOrSpawnSharedDaemon(caller)
            assertEquals(original, reused)
            assertEquals(9999L, authorized)
        } finally {
            owner.process.onPrctl = { LinuxNative.SyscallResult.Success(0L) }
            manager.stop()
        }
    }

    @AfterEach
    fun resetContainmentState() {
        ContainmentStateRegistry.processState = ContainerState()
        ContainmentStateRegistry.threadState = ContainerState()
    }

    @Test
    fun `spawn is allowed when only an outer OCI seccomp profile is present`() {
        val mockEngine = MockNativeEngine()
        val mockLauncher = MockProcessLauncher()
        mockLauncher.mockProcess = MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val manager = SupervisorDaemonManager(mockEngine, MockSocketManager(), mockLauncher)

        mockEngine.process.onPrctl = {
            LinuxNative.SyscallResult.Success(2L)
        }

        val context = manager.getOrSpawnSharedDaemon()
        assertTrue(mockLauncher.startProcessCalled)
        assertEquals(9999L, context.daemonProcess.pid())
    }

    @Test
    fun `spawn is refused after this JVM applied a mazewall filter`() {
        ContainmentStateRegistry.processState =
            ContainerState(filterDepth = 1, engineState = SeccompInstallationState.Verified)
        val mockEngine = MockNativeEngine()
        val manager = SupervisorDaemonManager(mockEngine, MockSocketManager(), MockProcessLauncher())

        val ex =
            assertThrows<dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException> {
                manager.getOrSpawnSharedDaemon()
            }
        assertTrue(ex.message!!.contains("mazewall seccomp"))
    }

    @Test
    fun `getOrSpawnSharedDaemon spawns daemon and sets ptracer`() {
        val mockEngine = MockNativeEngine()
        val mockLauncher = MockProcessLauncher()
        mockLauncher.mockProcess = MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val mockSocket = MockSocketManager()

        val manager = SupervisorDaemonManager(mockEngine, mockSocket, mockLauncher)

        var prctlCalled = false
        mockEngine.process.onPrctl = { command ->
            if (command is dev.mazewall.platform.syscall.PrctlCommand.SetPtracer && command.tracerPid == 9999L) {
                prctlCalled = true
            }
            LinuxNative.SyscallResult.Success(0L)
        }

        val context = manager.getOrSpawnSharedDaemon()

        assertNotNull(context)
        assertEquals(9999L, context.daemonProcess.pid())
        assertTrue(mockLauncher.startProcessCalled)
        assertTrue(prctlCalled, "prctl(PR_SET_PTRACER) should be called with daemon PID")
    }

    @Test
    fun `stop cleans up daemon and triggers shutdown`() {
        val mockEngine = MockNativeEngine()
        val mockLauncher = MockProcessLauncher()
        mockLauncher.mockProcess = MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val mockSocket = MockSocketManager()

        val manager = SupervisorDaemonManager(mockEngine, mockSocket, mockLauncher)
        manager.getOrSpawnSharedDaemon()

        var writeCalledWithShutdown = false
        mockEngine.memory.onWrite = { _, buf, count ->
            if (count == 1L) {
                val byte = buf.readByte(0L)
                if (byte == 0x53.toByte()) { // 'S'
                    writeCalledWithShutdown = true
                }
            }
            LinuxNative.SyscallResult.Success(count)
        }

        manager.stop()

        assertTrue(mockSocket.connectCalled)
        assertTrue(writeCalledWithShutdown, "Should write shutdown command to daemon socket")
        assertEquals(1, mockSocket.closeCalledCount.get())
    }

    @Test
    fun `unexpected daemon exit reports only the bounded output tail and invokes handler`() {
        val mockEngine = MockNativeEngine()
        val mockLauncher = MockProcessLauncher()
        val output = java.io.PipedInputStream()
        val writer = java.io.PipedOutputStream(output)
        writer.write((SupervisorDaemon.DAEMON_READY_SENTINEL + "\n").toByteArray())
        val exitWaitEntered = CountDownLatch(1)
        val exited = CountDownLatch(1)
        val mockProcess = object : MockProcess(9999L, exitVal = 42) {
            override fun getInputStream(): java.io.InputStream = output

            override fun waitFor(): Int {
                exitWaitEntered.countDown()
                exited.await()
                return 42
            }
        }
        mockLauncher.mockProcess = mockProcess
        val mockSocket = MockSocketManager()

        val exitLatch = CountDownLatch(1)
        val exitCodeReceived = java.util.concurrent.atomic
            .AtomicInteger(-1)
        val manager = SupervisorDaemonManager(mockEngine, mockSocket, mockLauncher, onUnexpectedExit = { exitCode ->
            exitCodeReceived.set(exitCode)
            exitLatch.countDown()
        })

        val reports = mutableListOf<MazewallEvents.DaemonExited>()
        val listener = DiagnosticEventListener { event ->
            if (event is MazewallEvents.DaemonExited && event.pid == 9999L && event.exitCode == 42) reports.add(event)
        }
        MazewallEvents.register(listener)
        try {
            val context = manager.getOrSpawnSharedDaemon()
            writer.use {
                repeat(80) { index -> it.write("diagnostic-$index\n".toByteArray()) }
                it.write(("x".repeat(32_768) + "\n").toByteArray())
                it.write(("z".repeat(2_048) + "\n").toByteArray())
                it.write("last diagnostic\n".toByteArray())
            }
            try {
                assertTrue(exitWaitEntered.await(2, TimeUnit.SECONDS), "Output EOF must still observe later process death")
            } finally {
                mockProcess.setAlive(false)
                exited.countDown()
            }
            assertTrue(exitLatch.await(5, TimeUnit.SECONDS), "Expected unexpected exit handler to be invoked")
            assertEquals(42, exitCodeReceived.get())
            val expected = buildList {
                add("[20 daemon log lines omitted]")
                (18..79).forEach { add("diagnostic-$it") }
                add("z".repeat(2_048))
                add("last diagnostic")
            }
            assertEquals(expected, reports.single().lastLogLines)
            assertEquals(expected, context.logTail.reportLines())
        } finally {
            MazewallEvents.unregister(listener)
            writer.close()
            exited.countDown()
            manager.stop()
        }
    }

    @Test
    fun `dead daemon transitions once and is replaced on the next lookup`() {
        val mockEngine = MockNativeEngine()
        val first = MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val second = MockProcess(10000L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val mockLauncher = object : MockProcessLauncher(first) {
            var starts = 0

            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
            ): Process {
                starts++
                return super.startProcess(args, redirectErrorStream)
            }
        }
        val exits = AtomicInteger(0)
        val manager = SupervisorDaemonManager(mockEngine, MockSocketManager(), mockLauncher, onUnexpectedExit = { exits.incrementAndGet() })

        val initial = manager.getOrSpawnSharedDaemon()
        first.setAlive(false)
        mockLauncher.mockProcess = second

        val replacement = manager.getOrSpawnSharedDaemon()

        assertEquals(9999L, initial.daemonProcess.pid())
        assertEquals(10000L, replacement.daemonProcess.pid())
        assertEquals(2, mockLauncher.starts)
        assertEquals(1, exits.get(), "a dead daemon must transition to Defunct exactly once")
        initial.logTail.record("late output from original daemon")
        assertFalse(replacement.logTail.reportLines().contains("late output from original daemon"))
        manager.stop()
    }

    @Test
    fun `spawnDaemon falls back to short temp directory when default socket path is too long`() {
        val mockEngine = MockNativeEngine()
        val mockLauncher = object : MockProcessLauncher() {
            override fun createTempDirectory(
                prefix: String,
                vararg attrs: FileAttribute<*>,
            ): Path {
                // Return an excessively long path that exceeds 107 bytes when suffix and /supervisor.sock is appended
                return java.nio.file.Paths
                    .get("/" + "a".repeat(120))
            }

            override fun createTempDirectory(
                dir: Path,
                prefix: String,
                vararg attrs: FileAttribute<*>,
            ): Path {
                return java.nio.file.Paths
                    .get("/tmp/fallback-mock-dir")
            }
        }
        mockLauncher.mockProcess = MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val mockSocket = MockSocketManager()

        val manager = SupervisorDaemonManager(mockEngine, mockSocket, mockLauncher)
        val context = manager.getOrSpawnSharedDaemon()

        try {
            assertNotNull(context)
            val pathBytes = context.socketPath.toByteArray(java.nio.charset.StandardCharsets.UTF_8)
            assertTrue(pathBytes.size < 108, "Fallback path should be under 108 bytes: ${context.socketPath}")
            assertEquals("/tmp/fallback-mock-dir/supervisor.sock", context.socketPath)
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `default death policy quarantines active installations without halting JVM`() {
        val mockEngine = MockNativeEngine()
        val first = MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val second = MockProcess(10000L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val mockLauncher = MockProcessLauncher(first)
        val quarantined = AtomicReference<Throwable?>()
        val manager = SupervisorDaemonManager(
            engine = mockEngine,
            socketManager = MockSocketManager(),
            processLauncher = mockLauncher,
            quarantineActive = { cause -> quarantined.set(cause) },
        )
        assertEquals(SupervisorDeathPolicy.QuarantineAndFailClosed, manager.currentDeathPolicy())
        val initial = manager.getOrSpawnSharedDaemon()
        assertFalse(manager.isDefunct)
        first.setAlive(false)
        mockLauncher.mockProcess = second
        val replacement = manager.getOrSpawnSharedDaemon()
        assertEquals(10000L, replacement.daemonProcess.pid())
        assertTrue(initial.daemonProcess === first)
        assertNotNull(quarantined.get())
        assertTrue(
            quarantined
            .get()!!
            .message
            .orEmpty()
            .contains("9999"),
        )
        manager.stop()
    }

    @Test
    fun `Supervision configureDeathPolicy updates and returns configured policy`() {
        val previous = Supervision.currentDeathPolicy()
        val custom = SupervisorDeathPolicy.Custom {}
        try {
            assertEquals(SupervisorDeathPolicy.QuarantineAndFailClosed, previous)
            Supervision.configureDeathPolicy(custom)
            assertSame(custom, Supervision.currentDeathPolicy())
            Supervision.configureDeathPolicy(SupervisorDeathPolicy.HaltJvm.DEFAULT)
            assertEquals(SupervisorDeathPolicy.HaltJvm(1), Supervision.currentDeathPolicy())
        } finally {
            Supervision.configureDeathPolicy(previous)
        }
    }

    @Test
    fun `stop closes daemon stdin before sending shutdown command and waiting`() {
        val mockEngine = MockNativeEngine()
        val mockLauncher = MockProcessLauncher()
        val stdinClosed =
            java.util.concurrent.atomic
                .AtomicBoolean(false)
        val stdinClosedBeforeSocketShutdown =
            java.util.concurrent.atomic
                .AtomicBoolean(false)
        val stdinStream = object : java.io.ByteArrayOutputStream() {
            override fun close() {
                super.close()
                stdinClosed.set(true)
            }
        }
        mockLauncher.mockProcess = object : MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n") {
            override fun getOutputStream(): java.io.OutputStream = stdinStream
        }
        val mockSocket = MockSocketManager()
        mockEngine.memory.onWrite = { _, buf, count ->
            if (count == 1L && buf.readByte(0L) == 0x53.toByte()) {
                stdinClosedBeforeSocketShutdown.set(stdinClosed.get())
            }
            LinuxNative.SyscallResult.Success(count)
        }

        val manager = SupervisorDaemonManager(mockEngine, mockSocket, mockLauncher)
        manager.getOrSpawnSharedDaemon()
        manager.stop()

        assertTrue(stdinClosed.get(), "stop() must close daemon stdin to signal EOF shutdown")
        assertTrue(stdinClosedBeforeSocketShutdown.get(), "stop() must close stdin before writing socket wakeup byte")
        assertTrue(mockSocket.connectCalled)
    }
}
