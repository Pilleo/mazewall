package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeProcess
import dev.mazewall.enforcer.api.MockProcess
import dev.mazewall.enforcer.api.MockProcessLauncher
import dev.mazewall.enforcer.api.MockSocketManager
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.DaemonPtracer
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.seccomp.SeccompInstallationState
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertSame

internal fun supervisorBootstrapObservations(
    seen: MutableList<Path>,
    children: List<Pid> = listOf(Pid(556)),
    helperGone: AtomicBoolean = AtomicBoolean(false),
    helperMalformed: AtomicBoolean = AtomicBoolean(false),
    helperMode: AtomicReference<String> = AtomicReference("normal"),
    helperPid: Pid = Pid(556),
    daemonPid: Pid = Pid(555),
    change: (Path) -> Unit = {},
) = HelperSecurityObservation(
    namespaceKey = { path ->
        seen.add(path)
        change(path)
        "(dev=4,ino=5)"
    },
    readBounded = { path, _ ->
        seen.add(path)
        change(path)
        val pid = path.getName(1).toString().let { if (it == "self") ProcessHandle.current().pid().toInt() else it.toInt() }
        if (pid == helperPid.value && path.fileName.toString() == "stat" && helperGone.get()) {
            throw java.nio.file.NoSuchFileException(path.toString())
        }
        renderBootstrapProcFile(path, pid, helperMalformed, helperMode).toByteArray()
    },
    childrenOf = { parent ->
        assertEquals(daemonPid, parent)
        children
    },
)

private fun renderBootstrapProcFile(
    path: Path,
    pid: Int,
    helperMalformed: AtomicBoolean,
    helperMode: AtomicReference<String>,
): String =
    when (path.fileName.toString()) {
        "stat" -> renderBootstrapStat(path, pid, helperMalformed, helperMode)
        "status" ->
            "Tgid:\t$pid\nPid:\t${path.parent.fileName}\nUid:\t1 1 1 1\nGid:\t2 2 2 2\nGroups:\t2\n" +
                "CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n" +
                "CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"
        "timens_offsets" -> "monotonic 0 0\nboottime 0 0\n"
        "uid_map", "gid_map" -> "0 0 4294967295\n"
        "mountinfo" -> "23 1 0:1 / / rw - tmpfs tmpfs rw\n24 23 0:2 / /proc rw - proc proc rw\n"
        else -> error("Unexpected observation $path")
    }

private fun renderBootstrapStat(
    path: Path,
    pid: Int,
    helperMalformed: AtomicBoolean,
    helperMode: AtomicReference<String>,
): String {
    if (pid == 556 && helperMalformed.get()) {
        return "$pid (bootstrap) ? " + "0 ".repeat(18) + "18 0\n"
    }
    val mode = helperMode.get()
    val state = if (pid == 556 && mode == "zombie") "Z" else "S"
    val replacedHelper = pid == 556 && mode == "replacement"
    val replacedOwner = path == Path.of("/proc/self/stat") && mode == "owner"
    val start = if (replacedHelper || replacedOwner) 18 else 17
    return "$pid (bootstrap) $state " + "0 ".repeat(18) + "$start 0\n"
}

class SupervisorDaemonConfinedBootstrapTest {
    @AfterEach
    fun resetContainmentState() {
        ContainmentStateRegistry.processState = ContainerState()
        ContainmentStateRegistry.threadState = ContainerState()
    }

    @Test
    fun `confined bootstrap selects private mode once and refuses legacy switch or replacement`() {
        val native = MockNativeEngine().apply { process.tid = Tid(333) }
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val seen = mutableListOf<Path>()
        var starts = 0
        val launcher = object : MockProcessLauncher(child) {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
            ): Process {
                starts++
                assertTrue(seen.any { it.toString().endsWith("/task/333/ns/time_for_children") })
                return super.startProcess(args, redirectErrorStream)
            }
        }
        val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(seen))
        try {
            val first = manager.prepareConfinedReadBootstrap()
            assertEquals("--confined-read-v1", launcher.lastArgs!!.last())
            assertTrue(seen.any { it.toString() == "/proc/555/task/555/ns/time_for_children" })
            assertEquals(ProcessIdentity(Pid(556), 17), first.confinedHelper?.identity)
            assertTrue(seen.any { it.toString() == "/proc/556/task/556/ns/time_for_children" })
            kotlin.test.assertSame(first, manager.prepareConfinedReadBootstrap())
            assertThrows<IllegalStateException> { manager.getOrSpawnSharedDaemon() }
            ContainmentStateRegistry.processState = ContainerState(filterDepth = 1, engineState = SeccompInstallationState.Verified)
            assertThrows<dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException> { manager.prepareConfinedReadBootstrap() }
            ContainmentStateRegistry.processState = ContainerState()
            manager.stop()
            assertThrows<IllegalStateException> { manager.prepareConfinedReadBootstrap() }
            assertThrows<IllegalStateException> { manager.getOrSpawnSharedDaemon() }
            assertEquals(1, starts)
            assertFalse(child.isAlive)
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `confined bootstrap forwards canonical prewarm policy to its supervisor`() {
        val property = SupervisorPrewarmBudget.PROPERTY
        val previous = System.getProperty(property)
        try {
            System.setProperty(property, "015000")
            val native = MockNativeEngine().apply { process.tid = Tid(333) }
            val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
            val launcher = MockProcessLauncher(child)
            val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(mutableListOf()))
            try {
                manager.prepareConfinedReadBootstrap()
                val args = requireNotNull(launcher.lastArgs)
                assertEquals(1, args.count { it.startsWith("-D$property=") })
                assertTrue(args.contains("-D$property=15000"))
                assertEquals("--confined-read-v1", args.last())
            } finally {
                manager.stop()
            }
        } finally {
            if (previous == null) System.clearProperty(property) else System.setProperty(property, previous)
        }
    }

    @Test
    fun `invalid confined prewarm policy prevents supervisor launch`() {
        val property = SupervisorPrewarmBudget.PROPERTY
        val previous = System.getProperty(property)
        try {
            System.setProperty(property, "15001")
            val native = MockNativeEngine().apply { process.tid = Tid(333) }
            val launcher = MockProcessLauncher(MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n"))
            val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(mutableListOf()))
            try {
                assertThrows<IllegalArgumentException> { manager.prepareConfinedReadBootstrap() }
                assertEquals(null, launcher.lastArgs)
            } finally {
                manager.stop()
            }
        } finally {
            if (previous == null) System.clearProperty(property) else System.setProperty(property, previous)
        }
    }

    @Test
    fun `confined hook that closes during commit prevents startup publication`() {
        val native = MockNativeEngine().apply { process.tid = Tid(333) }
        val registered = AtomicBoolean()
        val checks = AtomicInteger()
        val commitCheck = CountDownLatch(1)
        val resumeStarter = CountDownLatch(1)
        val streamClosed = CountDownLatch(1)
        val hookRef = AtomicReference<Thread>()
        val outcome = AtomicReference<SupervisorContext>()
        val failure = AtomicReference<Throwable>()
        val hookFailure = AtomicReference<Throwable>()
        val source = ByteArrayInputStream((SupervisorDaemon.DAEMON_READY_SENTINEL + "\n").toByteArray())
        val stream = object : InputStream() {
            override fun read(): Int {
                val next = source.read()
                if (next >= 0) return next
                streamClosed.await(5, TimeUnit.SECONDS)
                return -1
            }

            override fun read(
                buffer: ByteArray,
                offset: Int,
                length: Int,
            ): Int {
                val count = source.read(buffer, offset, length)
                if (count >= 0) return count
                streamClosed.await(5, TimeUnit.SECONDS)
                return -1
            }

            override fun close() {
                streamClosed.countDown()
            }
        }
        lateinit var starter: Thread
        val child = object : MockProcess(555) {
            override fun getInputStream(): InputStream = stream

            override fun isAlive(): Boolean {
                val observed = super.isAlive()
                if (Thread.currentThread() === starter && registered.get() && checks.incrementAndGet() == 2) {
                    commitCheck.countDown()
                    check(resumeStarter.await(5, TimeUnit.SECONDS)) { "starter was not released" }
                }
                return observed
            }
        }
        val launcher = object : MockProcessLauncher(child) {
            override fun addShutdownHook(hook: Thread) {
                super.addShutdownHook(hook)
                hookRef.set(hook)
                registered.set(true)
            }
        }
        val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(mutableListOf()), onUnexpectedExit = {})
        starter = Thread {
            try {
                outcome.set(manager.prepareConfinedReadBootstrap())
            } catch (caught: Throwable) {
                failure.set(caught)
            }
        }
        try {
            starter.start()
            assertTrue(commitCheck.await(5, TimeUnit.SECONDS), "starter did not reach the commit check")
            val hook = checkNotNull(hookRef.get())
            hook.uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, caught -> hookFailure.set(caught) }
            hook.start()
            hook.join(5_000)
            assertFalse(hook.isAlive, "the original hook did not retire")
            kotlin.test.assertNull(hookFailure.get())
            assertFalse(child.isAlive)
            resumeStarter.countDown()
            starter.join(5_000)
            assertFalse(starter.isAlive, "starter did not finish")
            assertNotNull(failure.get(), "closed owner must not be published as a successful startup")
            kotlin.test.assertNull(outcome.get())
        } finally {
            resumeStarter.countDown()
            streamClosed.countDown()
            starter.join(5_000)
            hookRef.get()?.let { hook ->
                hook.join(5_000)
                launcher.removeShutdownHook(hook)
            }
            if (!starter.isAlive) manager.stop()
        }
    }

    @Test
    fun `confined registration failure retains and removes the exact dispatched hook once`() {
        val native = MockNativeEngine().apply { process.tid = Tid(333) }
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        var ptracerCalls = 0
        native.process.onPrctl = { command ->
            if (command is PrctlCommand.SetPtracer) ptracerCalls++
            LinuxNative.SyscallResult.Success(0L)
        }
        val registrationFailure = java.io.IOException("registration outcome is ambiguous")
        val removed = mutableListOf<Thread>()
        val deleted = mutableListOf<Path>()
        lateinit var dispatched: Thread
        val launcher = object : MockProcessLauncher(child) {
            override fun addShutdownHook(hook: Thread) {
                dispatched = hook
                super.addShutdownHook(hook)
                throw registrationFailure
            }

            override fun removeShutdownHook(hook: Thread) {
                removed.add(hook)
                super.removeShutdownHook(hook)
            }

            override fun deleteIfExists(path: Path): Boolean = deleted.add(path)
        }
        val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(mutableListOf()))
        try {
            val observed = assertThrows<java.io.IOException> { manager.prepareConfinedReadBootstrap() }
            assertSame(registrationFailure, observed)
            assertFalse(child.isAlive)
            assertEquals(2, deleted.size)
            assertEquals(1, removed.size, "The originally dispatched hook must be removed once")
            assertSame(dispatched, removed.single())
            assertTrue(launcher.shutdownHooks.isEmpty())
            manager.stop()
            assertEquals(1, removed.size)
            assertThrows<IllegalStateException> { manager.prepareConfinedReadBootstrap() }
            assertThrows<IllegalStateException> { manager.getOrSpawnSharedDaemon() }
            assertEquals(1, ptracerCalls)
            // Reactivate only the test double to probe the cached original object identity.
            child.setAlive(true)
            DaemonPtracer.authorize(native, child)
            assertEquals(2, ptracerCalls, "Failed startup must forget its original ptracer selection")
        } finally {
            try {
                manager.stop()
            } finally {
                DaemonPtracer.retire(native, child)
            }
        }
    }

    @Test
    fun `failed confined startup preserves a newer ptracer selection`() {
        val native = MockNativeEngine().apply { process.tid = Tid(333) }
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val newer = MockProcess(777, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val registrationFailure = java.io.IOException("registration outcome is ambiguous")
        var ptracerCalls = 0
        native.process.onPrctl = { command ->
            if (command is PrctlCommand.SetPtracer) ptracerCalls++
            LinuxNative.SyscallResult.Success(0L)
        }
        val launcher = object : MockProcessLauncher(child) {
            override fun addShutdownHook(hook: Thread) {
                DaemonPtracer.authorize(native, newer)
                super.addShutdownHook(hook)
                throw registrationFailure
            }
        }
        val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(mutableListOf()))
        try {
            assertSame(registrationFailure, assertThrows<java.io.IOException> { manager.prepareConfinedReadBootstrap() })
            assertFalse(child.isAlive)
            assertTrue(launcher.shutdownHooks.isEmpty())
            assertEquals(2, ptracerCalls)
            DaemonPtracer.authorize(native, newer)
            assertEquals(2, ptracerCalls, "Retiring the original must preserve the newer selection")
        } finally {
            try {
                manager.stop()
            } finally {
                DaemonPtracer.retire(native, child)
                DaemonPtracer.retire(native, newer)
            }
        }
    }

    @Test
    fun `failed confined ptracer bookkeeping preserves fatal after child rollback`() {
        val process = MockNativeProcess().apply { tid = Tid(333) }
        val fatal = LinkageError("ptracer bookkeeping failed")
        var failBookkeeping = false
        val native = object : MockNativeEngine(process = process) {
            override val process: MockNativeProcess
                get() = if (failBookkeeping) throw fatal else super.process
        }
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val startupFailure = java.io.IOException("registration outcome is ambiguous")
        val deleted = mutableListOf<Path>()
        val launcher = object : MockProcessLauncher(child) {
            override fun addShutdownHook(hook: Thread) {
                super.addShutdownHook(hook)
                failBookkeeping = true
                throw startupFailure
            }

            override fun deleteIfExists(path: Path): Boolean = deleted.add(path)
        }
        val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(mutableListOf()))
        try {
            val observed = assertThrows<LinkageError> { manager.prepareConfinedReadBootstrap() }
            assertSame(fatal, observed)
            assertTrue(observed.suppressed.any { it === startupFailure })
            assertFalse(child.isAlive)
            assertTrue(launcher.shutdownHooks.isEmpty())
            assertEquals(2, deleted.size)
        } finally {
            failBookkeeping = false
            try {
                manager.stop()
            } finally {
                DaemonPtracer.retire(native, child)
            }
        }
    }

    @Test
    fun `confined stop retires original resources despite fatal ptracer bookkeeping`() {
        verifyConfinedStopAfterPtracerFailure(LinkageError("controlled ptracer failure"), null)
    }

    @Test
    fun `confined stop promotes fatal resource failure over ordinary ptracer bookkeeping`() {
        verifyConfinedStopAfterPtracerFailure(java.io.IOException("controlled ptracer failure"), LinkageError("controlled hook failure"))
    }

    @Test
    fun `confined stop restores interruption after original resource retirement`() {
        verifyConfinedStopAfterPtracerFailure(InterruptedException("controlled ptracer interruption"), null)
    }

    private fun verifyConfinedStopAfterPtracerFailure(
        ptracerFailure: Throwable,
        hookFailure: Error?,
    ) {
        val process = MockNativeProcess().apply { tid = Tid(333) }
        var failBookkeeping = false
        val native = object : MockNativeEngine(process = process) {
            override val process: MockNativeProcess
                get() = if (failBookkeeping) throw ptracerFailure else super.process
        }
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val deleted = mutableListOf<Path>()
        var hookAttempts = 0
        var failHook = true
        val launcher = object : MockProcessLauncher(child) {
            override fun removeShutdownHook(hook: Thread) {
                hookAttempts++
                if (failHook && hookAttempts == 1 && hookFailure != null) throw hookFailure
                super.removeShutdownHook(hook)
            }

            override fun deleteIfExists(path: Path): Boolean = deleted.add(path)
        }
        val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(mutableListOf()), onUnexpectedExit = {})
        try {
            manager.prepareConfinedReadBootstrap()
            failBookkeeping = true
            val observed = assertThrows<Throwable> { manager.stop() }
            assertSame(hookFailure ?: ptracerFailure, observed)
            if (hookFailure != null) assertTrue(observed.suppressed.any { it === ptracerFailure })
            assertEquals(ptracerFailure is InterruptedException, Thread.interrupted())
            assertFalse(child.isAlive)
            assertEquals(1, hookAttempts)
            assertEquals(2, deleted.size)

            failBookkeeping = false
            manager.stop()
            assertTrue(launcher.shutdownHooks.isEmpty())
            assertEquals(if (hookFailure == null) 1 else 2, hookAttempts)
            assertEquals(2, deleted.size)
        } finally {
            Thread.interrupted()
            failHook = false
            failBookkeeping = false
            try {
                manager.stop()
            } finally {
                DaemonPtracer.retire(native, child)
            }
        }
    }

    @Test
    fun `postcommit startup failure preserves the confined ptracer selection`() {
        val native = MockNativeEngine().apply { process.tid = Tid(333) }
        var ptracerCalls = 0
        native.process.onPrctl = { command ->
            if (command is PrctlCommand.SetPtracer) ptracerCalls++
            LinuxNative.SyscallResult.Success(0L)
        }
        val postcommitFailure = IllegalStateException("postcommit liveness failed")
        val registered = AtomicBoolean()
        val checks = AtomicInteger()
        val closed = CountDownLatch(1)
        val source = ByteArrayInputStream((SupervisorDaemon.DAEMON_READY_SENTINEL + "\n").toByteArray())
        val stream = object : InputStream() {
            override fun read(): Int {
                val next = source.read()
                if (next >= 0) return next
                closed.await(5, TimeUnit.SECONDS)
                return -1
            }

            override fun close() {
                closed.countDown()
            }
        }
        val child = object : MockProcess(555) {
            override fun getInputStream(): InputStream = stream

            override fun isAlive(): Boolean {
                if (registered.get() && checks.incrementAndGet() == 3) throw postcommitFailure
                return super.isAlive()
            }
        }
        val launcher = object : MockProcessLauncher(child) {
            override fun addShutdownHook(hook: Thread) {
                super.addShutdownHook(hook)
                registered.set(true)
            }
        }
        val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(mutableListOf()))
        try {
            assertSame(postcommitFailure, assertThrows<IllegalStateException> { manager.prepareConfinedReadBootstrap() })
            assertEquals(1, ptracerCalls)
            DaemonPtracer.authorize(native, child)
            assertEquals(1, ptracerCalls, "A committed owner's selection must not be retired by startup failure handling")
        } finally {
            closed.countDown()
            try {
                manager.stop()
            } finally {
                DaemonPtracer.retire(native, child)
            }
        }
    }

    @Test
    fun `confined hook removal failure is retained without replay after independent cleanup`() {
        val native = MockNativeEngine().apply { process.tid = Tid(333) }
        val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val registrationFailure = java.io.IOException("registration outcome is ambiguous")
        val fatal = LinkageError("hook removal failed")
        val removed = mutableListOf<Thread>()
        val deleted = mutableListOf<Path>()
        val launcher = object : MockProcessLauncher(child) {
            override fun addShutdownHook(hook: Thread) {
                super.addShutdownHook(hook)
                throw registrationFailure
            }

            override fun removeShutdownHook(hook: Thread) {
                removed.add(hook)
                throw fatal
            }

            override fun deleteIfExists(path: Path): Boolean = deleted.add(path)
        }
        val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(mutableListOf()))
        val observed = assertThrows<LinkageError> { manager.prepareConfinedReadBootstrap() }
        assertSame(fatal, observed)
        assertFalse(child.isAlive)
        assertEquals(2, deleted.size)
        assertEquals(1, removed.size)
        assertSame(fatal, assertThrows<LinkageError> { manager.stop() })
        assertEquals(1, removed.size)
        assertEquals(2, deleted.size)
    }

    @Test
    fun `bootstrap observation failure retires acquired daemon and never accepts its ready sentinel`() {
        for (task in listOf(333, 555, 556)) {
            val native = MockNativeEngine().apply { process.tid = Tid(333) }
            val child = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
            val launcher = MockProcessLauncher(child)
            val denied = java.nio.file.AccessDeniedException("controlled time domain")
            val observer = supervisorBootstrapObservations(mutableListOf()) { path ->
                if (path.toString().endsWith("/task/$task/ns/time_for_children")) throw denied
            }
            val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, observer)
            try {
                val failure = assertThrows<ConfinedHelperRejection> { manager.prepareConfinedReadBootstrap() }
                assertEquals(ConfinedRejectReason.Permission, failure.reason)
                assertEquals(13, failure.errno)
                assertSame(denied, failure.cause)
                assertEquals(task != 333, launcher.startProcessCalled)
                if (launcher.startProcessCalled) assertFalse(child.isAlive)
                assertTrue(launcher.shutdownHooks.isEmpty())
            } finally {
                manager.stop()
            }
        }
    }

    @Test
    fun `confined bootstrap refuses missing or ambiguous acquired helper identities`() {
        for (children in listOf(emptyList(), listOf(Pid(556), Pid(557)))) {
            val native = MockNativeEngine().apply { process.tid = Tid(333) }
            val daemon = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
            val launcher = MockProcessLauncher(daemon)
            val manager = SupervisorDaemonManager(native, MockSocketManager(), launcher, supervisorBootstrapObservations(mutableListOf(), children))
            try {
                val failure = assertThrows<ConfinedHelperRejection> { manager.prepareConfinedReadBootstrap() }
                assertEquals(ConfinedRejectReason.Ancestry, failure.reason)
                assertFalse(daemon.isAlive)
                assertTrue(launcher.shutdownHooks.isEmpty())
                assertThrows<IllegalStateException> { manager.prepareConfinedReadBootstrap() }
            } finally {
                manager.stop()
            }
        }
    }

    @Test
    fun `confined bootstrap cannot upgrade a running legacy daemon`() {
        val launcher = MockProcessLauncher(MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n"))
        val manager = SupervisorDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        try {
            val legacy = manager.getOrSpawnSharedDaemon()
            assertThrows<IllegalStateException> { manager.prepareConfinedReadBootstrap() }
            assertSame(legacy, manager.getOrSpawnSharedDaemon())
            assertFalse("--confined-read-v1" in launcher.lastArgs!!)
        } finally {
            manager.stop()
        }
    }
}
