package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockProcess
import io.mazewall.enforcer.api.MockProcessLauncher
import io.mazewall.enforcer.api.MockSocketManager
import io.mazewall.enforcer.api.execution.DrainReport
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus
import io.mazewall.enforcer.diagnostics.DiagnosticEventListener
import io.mazewall.enforcer.diagnostics.MazewallEvents
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.readByte
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.seccomp.SeccompInstallationState
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.lang.reflect.InvocationTargetException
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
    fun `canonical acquisition counts blocked helper startup then retains failure`() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val cleanup = AtomicInteger()
        val failure = IllegalArgumentException("controlled launch failure")
        val launcher = object : MockProcessLauncher() {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
            ): Process {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                throw failure
            }

            override fun deleteIfExists(path: Path): Boolean {
                cleanup.incrementAndGet()
                return super.deleteIfExists(path)
            }
        }
        val manager = SupervisorDaemonManager(
            MockNativeEngine().apply { process.tid = Tid(333) },
            MockSocketManager(),
            launcher,
            supervisorBootstrapObservations(mutableListOf()),
        )
        val owner = ManagedRuntime.newCanonicalAcquisition()
        val state = owner.javaClass
            .getDeclaredField("state")
            .apply { isAccessible = true }
        state.set(owner, io.mazewall.enforcer.api.execution.CanonicalAcquisitionState.Starting)
        val inFlight = owner.javaClass
            .getDeclaredField("setupInFlight")
            .apply { isAccessible = true }
        inFlight.setBoolean(owner, true)
        val actor = owner.javaClass
            .getDeclaredField("startActor")
            .apply { isAccessible = true }
        val start = owner.javaClass
            .getDeclaredMethod("startHelper", SupervisorDaemonManager::class.java)
            .apply { isAccessible = true }
        val observed = AtomicReference<Throwable>()
        val starter = Thread {
            actor.set(owner, Thread.currentThread())
            try {
                start.invoke(owner, manager)
            } catch (failure: InvocationTargetException) {
                observed.set(failure.cause)
            } finally {
                inFlight.setBoolean(owner, false)
            }
        }
        try {
            starter.start()
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.retire(Duration.ofSeconds(1)))
        } finally {
            release.countDown()
            starter.join(5000)
        }
        assertFalse(starter.isAlive)
        assertSame(failure, observed.get())
        val rollbackCalls = cleanup.get()
        assertTrue(rollbackCalls > 0)
        val unknown = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(Duration.ofSeconds(1)))
        assertSame(failure, unknown.history)
        assertEquals(rollbackCalls, cleanup.get())
    }

    @Test
    fun `unknown acquisition is not reported pending while setup is still marked in flight`() {
        val owner = ManagedRuntime.newCanonicalAcquisition()
        val state = owner.javaClass.getDeclaredField("state").apply { isAccessible = true }
        state.set(owner, io.mazewall.enforcer.api.execution.CanonicalAcquisitionState.Unknown)
        owner.javaClass
            .getDeclaredField("setupInFlight")
            .apply { isAccessible = true }
            .setBoolean(owner, true)
        val cause = IllegalStateException("helper cleanup failed")
        owner.javaClass
            .getDeclaredField("primary")
            .apply { isAccessible = true }
            .set(owner, cause)

        val status = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.status())

        assertSame(cause, status.history)
    }

    private fun startedCanonicalHelper(manager: SupervisorDaemonManager): io.mazewall.enforcer.api.execution.CanonicalAcquisition {
        val owner = ManagedRuntime.newCanonicalAcquisition()
        val state = owner.javaClass
            .getDeclaredField("state")
            .apply { isAccessible = true }
        state.set(owner, io.mazewall.enforcer.api.execution.CanonicalAcquisitionState.Starting)
        owner.javaClass
            .getDeclaredField("startActor")
            .apply { isAccessible = true }
            .set(owner, Thread.currentThread())
        owner.javaClass
            .getDeclaredMethod("startHelper", SupervisorDaemonManager::class.java)
            .apply { isAccessible = true }
            .invoke(owner, manager)
        return owner
    }

    internal data class SyntheticHistoryHelper(
        val manager: SupervisorDaemonManager,
        val process: MockProcess,
        val context: SupervisorContext,
        val entered: CountDownLatch,
        val release: CountDownLatch,
        val stops: AtomicInteger,
    )

    // Test-only composition; the simulated process is not an OS-owned helper.
    internal fun attachSyntheticHistoryHelper(
        owner: io.mazewall.enforcer.api.execution.CanonicalAcquisition,
        relayContext: SupervisorContext,
    ): SyntheticHistoryHelper {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val stops = AtomicInteger()
        val process = MockProcess(ProcessHandle.current().pid(), SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val launcher = object : MockProcessLauncher(process) {
            override fun removeShutdownHook(hook: Thread) {
                stops.incrementAndGet()
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                super.removeShutdownHook(hook)
            }
        }
        val gone = AtomicBoolean(false)
        val helperPid = checkNotNull(relayContext.confinedHelper).identity.pid
        val manager = SupervisorDaemonManager(
            MockNativeEngine().apply { this.process.tid = Tid(333) },
            MockSocketManager(),
            launcher,
            supervisorBootstrapObservations(
                mutableListOf(),
                children = listOf(helperPid),
                helperGone = gone,
                helperPid = helperPid,
                daemonPid = Pid(process.pid().toInt()),
            ),
        )
        manager.onUnexpectedExit = {}
        val state = owner.javaClass
            .getDeclaredField("state")
            .apply { isAccessible = true }
        val prior = state.get(owner)
        state.set(owner, io.mazewall.enforcer.api.execution.CanonicalAcquisitionState.Starting)
        owner.javaClass
            .getDeclaredField("startActor")
            .apply { isAccessible = true }
            .set(owner, Thread.currentThread())
        val previousProcessState = ContainmentStateRegistry.processState
        try {
            ContainmentStateRegistry.processState = ContainerState()
            owner.javaClass
                .getDeclaredMethod("startHelper", SupervisorDaemonManager::class.java)
                .apply { isAccessible = true }
                .invoke(owner, manager)
        } finally {
            ContainmentStateRegistry.processState = previousProcessState
            state.set(owner, prior)
        }
        val context = relayContext.copy(daemonProcess = process)
        val handleField = manager.javaClass
            .getDeclaredField("handleRef")
            .apply { isAccessible = true }

        @Suppress("UNCHECKED_CAST")
        val handle = handleField.get(manager) as AtomicReference<Any>
        val running = handle
            .get()
            .javaClass
            .getDeclaredConstructor(SupervisorContext::class.java)
            .apply { isAccessible = true }
            .newInstance(context)
        handle.set(running)
        manager.javaClass
            .getDeclaredField("confinedOriginalContext")
            .apply { isAccessible = true }
            .set(manager, context)
        owner.javaClass
            .getDeclaredField("startedHelperContext")
            .apply { isAccessible = true }
            .set(owner, context)
        gone.set(true)
        return SyntheticHistoryHelper(manager, process, context, entered, release, stops)
    }

    @Test
    fun `canonical acquisition remains pending while started helper stop is in flight`() {
        val helperGone = AtomicBoolean(false)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val launcher = object : MockProcessLauncher(child) {
            override fun removeShutdownHook(hook: Thread) {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                super.removeShutdownHook(hook)
            }
        }
        val manager = SupervisorDaemonManager(
            MockNativeEngine().apply { process.tid = Tid(333) },
            MockSocketManager(),
            launcher,
            supervisorBootstrapObservations(mutableListOf(), helperGone = helperGone),
        )
        manager.onUnexpectedExit = {}
        val owner = startedCanonicalHelper(manager)
        child.setAlive(false)
        helperGone.set(true)
        val result = AtomicReference<ManagedRuntimeAcquisitionStatus>()
        val retire = Thread { result.set(owner.retire(Duration.ofSeconds(5))) }
        try {
            retire.start()
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.status())
            assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.retire(Duration.ofSeconds(1)))
        } finally {
            release.countDown()
            retire.join(5000)
        }
        assertFalse(retire.isAlive)
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(result.get())
    }

    @Test
    fun `canonical publication waits for manager termination and helper stop`() {
        val helperGone = AtomicBoolean(false)
        val stops = AtomicInteger()
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val launcher = object : MockProcessLauncher(child) {
            override fun removeShutdownHook(hook: Thread) {
                stops.incrementAndGet()
                super.removeShutdownHook(hook)
            }
        }
        val manager = SupervisorDaemonManager(
            MockNativeEngine().apply { process.tid = Tid(333) },
            MockSocketManager(),
            launcher,
            supervisorBootstrapObservations(mutableListOf(), helperGone = helperGone),
        )
        manager.onUnexpectedExit = {}
        val owner = startedCanonicalHelper(manager)
        child.setAlive(false)
        for (name in listOf("returned", "finished")) {
            owner.javaClass
                .getDeclaredField(name)
                .apply { isAccessible = true }
                .setBoolean(owner, true)
        }
        val publish = owner.javaClass
            .getDeclaredMethod("publishRetirement", DrainReport::class.java, Boolean::class.javaPrimitiveType)
            .apply { isAccessible = true }
        publish.invoke(owner, DrainReport.Complete, false)
        assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.status())
        assertEquals(0, stops.get())
        publish.invoke(owner, DrainReport.Complete, true)
        assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.status())
        assertEquals(0, stops.get())
        helperGone.set(true)
        owner.javaClass
            .getDeclaredMethod("retireStartedHelper")
            .apply { isAccessible = true }
            .invoke(owner)
        assertEquals(1, stops.get())
        publish.invoke(owner, DrainReport.Complete, true)
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.status())
    }

    @Test
    fun `canonical helper remains unknown when original helper is still observable`() {
        val stops = AtomicInteger()
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val launcher = object : MockProcessLauncher(child) {
            override fun removeShutdownHook(hook: Thread) {
                stops.incrementAndGet()
                super.removeShutdownHook(hook)
            }
        }
        val manager = SupervisorDaemonManager(
            MockNativeEngine().apply { process.tid = Tid(333) },
            MockSocketManager(),
            launcher,
            supervisorBootstrapObservations(mutableListOf()),
        )
        manager.onUnexpectedExit = {}
        val owner = startedCanonicalHelper(manager)
        child.setAlive(false)
        assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(Duration.ofSeconds(5)))
        assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(Duration.ofSeconds(5)))
        assertEquals(1, stops.get())
    }

    @Test
    fun `canonical helper observation failure is unknown without stop replay`() {
        val deny = AtomicBoolean(false)
        val stops = AtomicInteger()
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val launcher = object : MockProcessLauncher(child) {
            override fun removeShutdownHook(hook: Thread) {
                stops.incrementAndGet()
                super.removeShutdownHook(hook)
            }
        }
        val observations = supervisorBootstrapObservations(mutableListOf()) { path ->
            if (deny.get() && path == Path.of("/proc/556/stat")) throw java.nio.file.AccessDeniedException(path.toString())
        }
        val manager = SupervisorDaemonManager(
            MockNativeEngine().apply { process.tid = Tid(333) },
            MockSocketManager(),
            launcher,
            observations,
        )
        manager.onUnexpectedExit = {}
        val owner = startedCanonicalHelper(manager)
        child.setAlive(false)
        deny.set(true)
        val first = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(Duration.ofSeconds(5)))
        assertIs<java.nio.file.AccessDeniedException>(first.history)
        assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(Duration.ofSeconds(5)))
        assertEquals(1, stops.get())
    }

    @Test
    fun `canonical helper malformed replacement identity remains unknown`() {
        val malformed = AtomicBoolean(false)
        val stops = AtomicInteger()
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val launcher = object : MockProcessLauncher(child) {
            override fun removeShutdownHook(hook: Thread) {
                stops.incrementAndGet()
                super.removeShutdownHook(hook)
            }
        }
        val manager = SupervisorDaemonManager(
            MockNativeEngine().apply { process.tid = Tid(333) },
            MockSocketManager(),
            launcher,
            supervisorBootstrapObservations(mutableListOf(), helperMalformed = malformed),
        )
        manager.onUnexpectedExit = {}
        val owner = startedCanonicalHelper(manager)
        child.setAlive(false)
        malformed.set(true)
        assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(Duration.ofSeconds(5)))
        assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(Duration.ofSeconds(5)))
        assertEquals(1, stops.get())
    }

    @Test
    fun `canonical helper retirement checks incarnation and proc view`() {
        for (scenario in listOf("zombie", "replacement", "view", "owner", "proc")) {
            val mode = AtomicReference("normal")
            val changed = AtomicBoolean(false)
            val stops = AtomicInteger()
            val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
            val launcher = object : MockProcessLauncher(child) {
                override fun removeShutdownHook(hook: Thread) {
                    stops.incrementAndGet()
                    super.removeShutdownHook(hook)
                }
            }
            val observations = supervisorBootstrapObservations(mutableListOf(), helperMode = mode) { path ->
                if (changed.get() && (path == Path.of("/proc/self/ns/pid") || path == Path.of("/proc"))) error("changed proc view")
            }
            val manager = SupervisorDaemonManager(
                MockNativeEngine().apply { process.tid = Tid(333) },
                MockSocketManager(),
                launcher,
                observations,
            )
            manager.onUnexpectedExit = {}
            val owner = startedCanonicalHelper(manager)
            child.setAlive(false)
            mode.set(scenario)
            changed.set(scenario == "view" || scenario == "proc")
            val result = owner.retire(Duration.ofSeconds(5))
            if (scenario == "replacement") {
                assertIs<ManagedRuntimeAcquisitionStatus.Complete>(result)
            } else {
                assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(result)
            }
            owner.retire(Duration.ofSeconds(5))
            assertEquals(1, stops.get())
        }
    }

    @Test
    fun `canonical acquisition retains failed helper stop without replay`() {
        val attempts = AtomicInteger()
        val failure = IllegalArgumentException("controlled hook removal failure")
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val launcher = object : MockProcessLauncher(child) {
            override fun removeShutdownHook(hook: Thread) {
                attempts.incrementAndGet()
                throw failure
            }
        }
        val manager = SupervisorDaemonManager(
            MockNativeEngine().apply { process.tid = Tid(333) },
            MockSocketManager(),
            launcher,
            supervisorBootstrapObservations(mutableListOf()),
        )
        manager.onUnexpectedExit = {}
        val owner = startedCanonicalHelper(manager)
        child.setAlive(false)
        val first = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(Duration.ofSeconds(5)))
        assertSame(failure, first.history)
        assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(Duration.ofSeconds(5)))
        assertEquals(1, attempts.get())
    }

    @Test
    fun `canonical helper stop fatal remains unknown and releases retirement actor`() {
        val attempts = AtomicInteger()
        val fatal = AssertionError("controlled fatal hook removal")
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val launcher = object : MockProcessLauncher(child) {
            override fun removeShutdownHook(hook: Thread) {
                attempts.incrementAndGet()
                throw fatal
            }
        }
        val manager = SupervisorDaemonManager(
            MockNativeEngine().apply { process.tid = Tid(333) },
            MockSocketManager(),
            launcher,
            supervisorBootstrapObservations(mutableListOf()),
        )
        manager.onUnexpectedExit = {}
        val owner = startedCanonicalHelper(manager)
        child.setAlive(false)
        assertSame(fatal, assertFailsWith<AssertionError> { owner.retire(Duration.ofSeconds(5)) })
        val inFlight = owner.javaClass
            .getDeclaredField("retirementInFlight")
            .apply { isAccessible = true }
        assertFalse(inFlight.getBoolean(owner))
        val unknown = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(Duration.ofSeconds(5)))
        assertSame(fatal, unknown.history)
        assertEquals(1, attempts.get())
    }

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
            if (command is io.mazewall.platform.syscall.PrctlCommand.SetPtracer) ptracer = command.tracerPid
            LinuxNative.SyscallResult.Success(0L)
        }
        try {
            val original = manager.getOrSpawnSharedDaemon()
            io.mazewall.platform.process.DaemonPtracer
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
        io.mazewall.platform.process.DaemonPtracer
            .authorize(engine, MockProcess(12345L))
        engine.process.onPrctl = { LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L) }
        try {
            val failure = assertThrows<IllegalStateException> { manager.getOrSpawnSharedDaemon() }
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
            if (command is io.mazewall.platform.syscall.PrctlCommand.SetPtracer) authorized = command.tracerPid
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
            assertThrows<IllegalStateException> {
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
            if (command is io.mazewall.platform.syscall.PrctlCommand.SetPtracer && command.tracerPid == 9999L) {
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

        val manager = SupervisorDaemonManager(mockEngine, mockSocket, mockLauncher)

        val exitLatch = CountDownLatch(1)
        val exitCodeReceived = java.util.concurrent.atomic
            .AtomicInteger(-1)
        manager.onUnexpectedExit = { exitCode ->
            exitCodeReceived.set(exitCode)
            exitLatch.countDown()
        }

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
        val manager = SupervisorDaemonManager(mockEngine, MockSocketManager(), mockLauncher)
        val exits = AtomicInteger(0)
        manager.onUnexpectedExit = { exits.incrementAndGet() }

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
