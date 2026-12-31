package dev.mazewall.ffi.networking

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.api.MockProcess
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.internal.execution.HelperBinding
import dev.mazewall.enforcer.internal.execution.HelperSupportLifetime
import dev.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import dev.mazewall.enforcer.internal.execution.PreparedResourceSet
import dev.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import dev.mazewall.enforcer.internal.supervisor.ConfinedBinding
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperControl
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperJob
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProcessIo
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.ControlTag
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.ResultTag
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.RootTag
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperRejection
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperSession
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperTestData
import dev.mazewall.enforcer.internal.supervisor.ConfinedManifest
import dev.mazewall.enforcer.internal.supervisor.ConfinedReadRequest
import dev.mazewall.enforcer.internal.supervisor.ConfinedRejectReason
import dev.mazewall.enforcer.internal.supervisor.PoolProvisioning
import dev.mazewall.enforcer.internal.supervisor.ProcessIdentity
import dev.mazewall.enforcer.internal.supervisor.SocketHelper
import dev.mazewall.enforcer.internal.supervisor.SocketHelperPool
import dev.mazewall.enforcer.internal.supervisor.SocketHelperProcess
import dev.mazewall.enforcer.internal.supervisor.SocketHelperResult
import dev.mazewall.enforcer.internal.supervisor.SocketOperation
import dev.mazewall.enforcer.internal.supervisor.StopReason
import dev.mazewall.enforcer.internal.supervisor.SupervisorContext
import dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import dev.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.internal.PreparedPath
import dev.mazewall.ffi.enforcer.internal.duplicateHelperResource
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.seccomp.daemon.PreludeOutcome
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.platform.seccomp.daemon.SeccompDaemonEngine
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ConfinedHelperControlTest {
    @TempDir
    lateinit var directory: Path

    /** Real channels and stage interpreters; only the helper process/confinement effects are synthetic. */
    internal class RelayFixture(
        private val directory: Path,
        controlObservations: HelperSecurityObservation = HelperSecurityObservation(),
        decorateNative: (NativeEngine) -> NativeEngine = { it },
        beforeForwarded: () -> Unit = {},
        afterForwarded: () -> Unit = {},
        sharedObservations: HelperSecurityObservation? = null,
        onSealed: (() -> Unit)? = null,
    ) : AutoCloseable {
        val native = decorateNative(LinuxNative.snapshot())
        val observations = sharedObservations ?: HelperSecurityObservation()
        val controlObservationsUsed = sharedObservations ?: controlObservations
        private val pid = Pid(ProcessHandle.current().pid().toInt())
        val bootstrap = observations.observeAncestry(pid, native.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
        val roots = listOf(
            PreparedPath.open(Files.createDirectory(directory.resolve("application")), native),
            PreparedPath.open(Files.writeString(directory.resolve("support.jar"), "reviewed"), native),
        )
        val policy = CanonicalPolicyArtifact.worker(
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead(roots[0].requested)
                .allowFsRead(roots[1].requested)
                .build(),
        )
        private val resources = PreparedResourceSet.capture(policy.definition, native)

        private fun digest(bytes: ByteArray) = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

        val plan = PreparedHelperReadPlan.capture(
            policy,
            resources,
            HelperBinding(pid, bootstrap.identity.startTimeTicks, 13, resources.generation, digest(policy.toJson().toByteArray())),
            listOf(ReviewedHelperSupport(roots[1].requested, digest("reviewed".toByteArray()))),
            HelperSupportLifetime.NoWriters,
            native,
            bootstrap.ancestry,
        )
        val manifest = plan.manifest
        val child = ProcessIdentity(Pid(7001), 91)
        val reaps = AtomicInteger()
        val failReap = AtomicBoolean()
        val reapFailure = IOException("controlled retained helper reap failure")
        var beforeReap: () -> Unit = {}
        val retries = AtomicInteger()
        private val helperSockets = pair()
        val helper = ConfinedHelperChannel(native, helperSockets.second, { false }, { true })
        val pool = SocketHelperPool(PoolProvisioning.PrestartedConfined) {
            object : SocketHelper {
                override val confinedIdentity = child

                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("Legacy work")

                override fun runConfined(exchange: ConfinedHelperJob) {
                    val channel = ConfinedHelperChannel(native, helperSockets.first, { exchange.cancelled }, { true })
                    val io = ConfinedHelperProcessIo(channel, exchange, {}, { capability, owner ->
                        assertEquals(capability.identity, observations.observeRoot(owner.handle))
                    }, { _, owner -> observations.observeReadable(owner.handle, native) })
                    while (!exchange.cancelled) {
                        exchange.checkActive(ConfinedDeadline.now(native))
                        val ticket = exchange.poll(ConfinedDeadline.now(native))
                        if (ticket != null) {
                            if (ticket.command is ConfinedHelperJob.Command.ResultForwarded) beforeForwarded()
                            io.execute(ticket)
                            if (ticket.command is ConfinedHelperJob.Command.ResultForwarded) afterForwarded()
                        } else {
                            check(channel.pollFrame(exchange.operationDeadline) == null)
                        }
                    }
                }

                override fun retire() {
                    reaps.incrementAndGet()
                    beforeReap()
                    if (failReap.get()) throw reapFailure
                    helperSockets.first.close(native.fileSystem)
                }
            }
        }
        val control: ConfinedHelperControl
        private val connections = java.util.concurrent.CopyOnWriteArrayList<Connection>()
        private var retryEndpoint: (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit = { error("No endpoint") }

        init {
            pool.prewarm()
            control = ConfinedHelperControl(pool, SocketHelperProcess.ConfinedStartup(bootstrap, bootstrap), native, controlObservationsUsed, retryConnection = { socket ->
                retries.incrementAndGet()
                val old = connections.firstOrNull { it.accepted === socket }
                if (old == null) {
                    retryEndpoint(socket)
                } else {
                    assertTrue(old.loopEnded.isDone)
                    old.closeAllowed.countDown()
                }
            }, onSealed = onSealed)
        }

        private fun pair() =
            NativeArena.ofConfined().use { arena ->
            val pair = native.networking.socketpair(1, 1 or 0x80000, 0, arena.allocate(8))
            pair.getFdOrThrow("control test socketpair", FileDescriptorRole.UnixSocket) to pair.getFdOrThrow("control test socketpair", FileDescriptorRole.UnixSocket)
        }

        inner class Connection(
            holdClose: Boolean,
        ) : AutoCloseable {
            private val sockets = pair()
            val accepted = sockets.first
            val parentSocket = sockets.second
            val parent = ConfinedHelperChannel(native, sockets.second, { false }, { true })
            val closeAllowed = CountDownLatch(if (holdClose) 1 else 0)
            val loopEnded = CompletableFuture<PreludeOutcome>()
            val closed = CompletableFuture<Unit>()
            private val thread = Thread.ofPlatform().name("confined-control-fixture").start {
                try {
                    loopEnded.complete(control.handle(accepted, Deadline.afterMillis(5000)))
                } catch (failure: Throwable) {
                    loopEnded.completeExceptionally(failure)
                } finally {
                    try {
                        check(closeAllowed.await(10, TimeUnit.SECONDS))
                        accepted.close(native.fileSystem)
                        control.connectionClosed(accepted, SeccompCleanupOutcome.Complete)
                        closed.complete(Unit)
                    } catch (failure: Throwable) {
                        closed.completeExceptionally(failure)
                    }
                }
            }

            fun start(frame: Frame) {
                parent.send(byteArrayOf(0xe4.toByte()), frame.deadline)
                parent.sendFrame(frame)
            }

            override fun close() {
                closeAllowed.countDown()
                if (sockets.second.isLiveForIo()) sockets.second.close(native.fileSystem)
                thread.join(10_000)
                check(!thread.isAlive)
                closed.get(1, TimeUnit.SECONDS)
            }
        }

        fun connect(holdClose: Boolean = false) = Connection(holdClose).also(connections::add)

        fun loseHelper() = helperSockets.second.close(native.fileSystem)

        inner class Endpoint(
            retirementReply: ((Frame.Control) -> Frame)? = null,
        ) : AutoCloseable {
            val firstAccepted = CompletableFuture<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>>()
            val firstCleanup = CompletableFuture<SeccompCleanupOutcome>()
            var afterSocketClose: (FileDescriptor<*, FdState.Open, FdOwnership.Owned>) -> Unit = {}
            private val bound = CountDownLatch(1)
            private val path = directory.resolve("parent.sock")
            val context = SupervisorContext(
                path.toString(),
                directory,
                MockProcess(pid.value.toLong()),
                Thread(),
                SocketHelperProcess.ConfinedStartup(bootstrap, bootstrap),
                bootstrap.copy(identity = child),
            )
            private val sockets = object : SocketManager by RealSocketManager.capture(native) {
                override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
                    RealSocketManager.capture(native).createUnixServer(socketPath).also { bound.countDown() }

                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                    RealSocketManager.capture(native).close(fd)
                    afterSocketClose(fd)
                }
            }
            private val acceptThread = AtomicReference<Thread?>()
            private val daemonEngine = object : NativeEngine by native {
                override val raw = object : RawSyscallOperations by native.raw {
                    override fun poll(
                        fds: ManagedSegment,
                        nfds: Long,
                        timeout: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        val bounded = if (Thread.currentThread() === acceptThread.get() && timeout > 20) 20 else timeout
                        return native.raw.poll(fds, nfds, bounded)
                    }
                }
            }
            private val daemon = SeccompDaemonEngine(
                path.toString(),
                notifHandlerFactory = { _, _ -> error("No notification listener") },
                engine = daemonEngine,
                socketManager = sockets,
                hooks = dev.mazewall.platform.seccomp.daemon.SeccompConnectionHooks(
                    beforeListener = { socket, deadline ->
                        firstAccepted.complete(socket)
                        if (retirementReply == null) {
                            control.handle(socket, deadline)
                        } else {
                            val channel = ConfinedHelperChannel(native, socket, { false }, { true })
                            val cap = ConfinedDeadline.mint(native) { 5_000_000_000 }
                            assertContentEquals(byteArrayOf(0xe4.toByte()), channel.receive(1, cap))
                            val request = kotlin.test.assertIs<Frame.Control>(channel.receiveFrame(cap).frame)
                            assertEquals(ControlTag.Retire, request.tag)
                            channel.sendFrame(retirementReply(request), cap)
                            PreludeOutcome.Handled
                        }
                    },
                    afterConnectionClosed = { socket, outcome ->
                        control.connectionClosed(socket, outcome)
                        if (socket === firstAccepted.getNow(null)) firstCleanup.complete(outcome)
                    },
                ),
            )
            private val ended = CompletableFuture<Unit>()
            private val thread = Thread.ofPlatform().start {
                acceptThread.set(Thread.currentThread())
                try {
                    daemon.run()
                    ended.complete(Unit)
                } catch (failure: Throwable) {
                    ended.completeExceptionally(failure)
                }
            }

            init {
                check(bound.await(2, TimeUnit.SECONDS))
                retryEndpoint = daemon::retryConnectionCleanup
            }

            override fun close() {
                try {
                    daemon.triggerGlobalShutdown("parent fixture")
                    thread.join(10_000)
                    check(!thread.isAlive)
                    ended.get(1, TimeUnit.SECONDS)
                } finally {
                    daemon.close()
                }
            }
        }

        fun setup(
            connection: Connection,
            deadline: ConfinedDeadline,
        ) {
            connection.start(Frame.Setup(manifest, deadline))
            val setup = try {
                helper.receiveFrame(deadline).frame
            } catch (failure: Exception) {
                try {
                    connection.loopEnded.get(1, TimeUnit.SECONDS)
                } catch (controlFailure: Exception) {
                    failure.addSuppressed(controlFailure)
                }
                throw failure
            }
            assertEquals(Frame.Setup(manifest, deadline).binding, (setup as Frame.Setup).binding)
            helper.sendFrame(Frame.Control(ControlTag.SetupAccepted, manifest.binding, deadline))
            assertEquals(Frame.Control(ControlTag.SetupAccepted, manifest.binding, deadline), connection.parent.receiveFrame(deadline).frame)
            roots.forEachIndexed { index, root ->
                val offer = Frame.Root(RootTag.Offer, manifest.binding, index, deadline)
                val expected = Frame.Root(RootTag.Expected, manifest.binding, index, deadline)
                val received = Frame.Root(RootTag.Received, manifest.binding, index, deadline)
                connection.parent.sendFrame(offer)
                assertEquals(expected, connection.parent.receiveFrame(deadline).frame)
                duplicateHelperResource(root.descriptor, native).retireAfter { connection.parent.sendDescriptor(it, deadline) }
                assertEquals(offer, helper.receiveFrame(deadline).frame)
                helper.sendFrame(expected)
                helper.receiveDescriptor(deadline).retireAfter { assertEquals(manifest.capabilities[index].identity, observations.observeRoot(it.handle)) }
                helper.sendFrame(received)
                assertEquals(received, connection.parent.receiveFrame(deadline).frame, "Root $index must complete before the next offer")
            }
            val complete = Frame.Root(RootTag.Complete, manifest.binding, 2, deadline)
            connection.parent.sendFrame(complete)
            assertEquals(complete, helper.receiveFrame(deadline).frame)
            val ready = Frame.Control(ControlTag.Ready, manifest.binding, deadline)
            helper.sendFrame(ready)
            assertEquals(ready, connection.parent.receiveFrame(deadline).frame)
        }

        override fun close() {
            try {
                connections.forEach { it.closeAllowed.countDown() }
                connections.forEach(Connection::close)
            } finally {
                try {
                    pool.retire()
                } finally {
                    if (helperSockets.second.isLiveForIo()) helperSockets.second.close(native.fileSystem)
                    roots.asReversed().forEach(PreparedPath::retire)
                    plan.retire()
                    resources.retire()
                }
            }
        }
    }

    @Test
    fun `parent propagates fatal transfer rollback after ordinary setup rejection`() {
        val fatal = LinkageError("controlled pre-dispatch transfer close failure")
        val armed = AtomicBoolean()
        val attempts = mutableListOf<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
        var parentThread: Thread? = null
        RelayFixture(directory, decorateNative = { real ->
            object : NativeEngine by real {
                override val fileSystem = object : NativeFileSystem by real.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (armed.get() && Thread.currentThread() === parentThread) {
                            attempts.add(fd)
                            if (attempts.size == 1) throw fatal
                        }
                        return real.fileSystem.close(fd)
                    }
                }
            }
        }).use { f ->
            f.Endpoint().use { endpoint ->
                val retained = CompletableFuture<ConfinedHelperSession>()
                val result = CompletableFuture<ConfinedHelperPreparation>()
                val deadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
                val thread = Thread.ofPlatform().unstarted {
                    try {
                        result.complete(SupervisorInstaller.prepareConfinedHelper(f.plan, endpoint.context, f.native, deadline, { retained.complete(it) }))
                    } catch (failure: Throwable) {
                        result.completeExceptionally(failure)
                    }
                }
                parentThread = thread
                thread.start()
                try {
                    val session = retained.get(2, TimeUnit.SECONDS)
                    kotlin.test.assertIs<Frame.Setup>(f.helper.receiveFrame(deadline).frame)
                    f.helper.sendFrame(Frame.Control(ControlTag.SetupAccepted, f.manifest.binding, deadline))
                    kotlin.test.assertIs<Frame.Root>(f.helper.receiveFrame(deadline).frame)
                    armed.set(true)
                    f.helper.sendFrame(Frame.Control(ControlTag.Ready, f.manifest.binding, deadline))
                    val thrown = assertFailsWith<java.util.concurrent.ExecutionException> { result.get(2, TimeUnit.SECONDS) }
                    kotlin.test.assertSame(fatal, thrown.cause)
                    assertTrue(fatal.suppressed.any { it is Exception }, "Ordinary setup failure must remain as evidence")
                    assertEquals(2, attempts.size, "Transfer and control socket cleanup must both be attempted")
                    assertTrue(attempts[0].isLiveForIo(), "Failed transfer close retains its original owner")
                    assertTrue(!attempts[1].isLiveForIo(), "Independent control socket close must succeed")
                    assertTrue(!session.retired)
                    assertFails { session.requireReady(f.manifest.binding, ConfinedDeadline.mint(f.native) { 1_000_000_000 }) }
                    f.plan.validate()
                } finally {
                    armed.set(false)
                    thread.interrupt()
                    thread.join(6000)
                    check(!thread.isAlive)
                    val session = retained.get(2, TimeUnit.SECONDS)
                    session.retire(ConfinedDeadline.mint(f.native) { 5_000_000_000 })
                    attempts.filter { it.isLiveForIo() }.forEach { it.close(f.native.fileSystem) }
                }
            }
        }
    }

    @Test
    fun `parent preparation retains session before setup and publishes Ready only after every root and helper Ready`() {
        RelayFixture(directory).use { f ->
            f.Endpoint().use { endpoint ->
                val retained = CompletableFuture<ConfinedHelperSession>()
                val result = CompletableFuture<ConfinedHelperPreparation>()
                val deadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
                val thread = Thread.ofPlatform().start {
                    try {
                        result.complete(SupervisorInstaller.prepareConfinedHelper(f.plan, endpoint.context, f.native, deadline, { retained.complete(it) }))
                    } catch (failure: Throwable) {
                        result.completeExceptionally(failure)
                    }
                }
                try {
                    val session = retained.get(2, TimeUnit.SECONDS)
                    val binding = f.manifest.binding
                    val setup = kotlin.test.assertIs<Frame.Setup>(f.helper.receiveFrame(deadline).frame)
                    assertEquals(binding, setup.binding)
                    assertEquals(deadline, setup.deadline)
                    assertEquals(f.manifest.capabilities, setup.manifest.capabilities)
                    assertEquals(f.manifest.ancestry.canonical, setup.manifest.ancestry.canonical)
                    assertTrue(!result.isDone)
                    f.helper.sendFrame(Frame.Control(ControlTag.SetupAccepted, binding, deadline))
                    f.manifest.capabilities.forEachIndexed { index, capability ->
                        assertEquals(Frame.Root(RootTag.Offer, binding, index, deadline), f.helper.receiveFrame(deadline).frame)
                        f.helper.sendFrame(Frame.Root(RootTag.Expected, binding, index, deadline))
                        f.helper.receiveDescriptor(deadline).retireAfter { assertEquals(capability.identity, f.observations.observeRoot(it.handle)) }
                        assertTrue(!result.isDone)
                        f.helper.sendFrame(Frame.Root(RootTag.Received, binding, index, deadline))
                    }
                    assertEquals(Frame.Root(RootTag.Complete, binding, 2, deadline), f.helper.receiveFrame(deadline).frame)
                    assertTrue(!result.isDone, "COMPLETE is not helper Ready")
                    f.helper.sendFrame(Frame.Control(ControlTag.Ready, binding, deadline))
                    assertEquals(ConfinedHelperPreparation.Ready(binding, session), result.get(2, TimeUnit.SECONDS))
                    session.requireReady(binding, ConfinedDeadline.mint(f.native) { 5_000_000_000 })
                    f.plan.validate()
                    assertTrue(!session.retired)
                    session.retire(ConfinedDeadline.mint(f.native) { 5_000_000_000 })
                    assertTrue(session.retired)
                    assertEquals(1, f.reaps.get())
                    assertFails { session.requireReady(binding, ConfinedDeadline.mint(f.native) { 5_000_000_000 }) }
                    session.retire(ConfinedDeadline.mint(f.native) { 5_000_000_000 })
                    assertEquals(1, f.reaps.get())
                    f.plan.validate()
                } finally {
                    thread.interrupt()
                    thread.join(6000)
                    check(!thread.isAlive)
                }
            }
        }
    }

    @Test
    fun `parent rejects premature helper Ready and retains its plan through authenticated cleanup reconnect`() {
        RelayFixture(directory).use { f ->
            f.Endpoint().use { endpoint ->
                val retained = CompletableFuture<ConfinedHelperSession>()
                val result = CompletableFuture<ConfinedHelperPreparation>()
                val deadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
                val thread = Thread.ofPlatform().start {
                    try {
                        result.complete(SupervisorInstaller.prepareConfinedHelper(f.plan, endpoint.context, f.native, deadline, { retained.complete(it) }))
                    } catch (failure: Throwable) {
                        result.completeExceptionally(failure)
                    }
                }
                try {
                    val session = retained.get(2, TimeUnit.SECONDS)
                    kotlin.test.assertIs<Frame.Setup>(f.helper.receiveFrame(deadline).frame)
                    f.helper.sendFrame(Frame.Control(ControlTag.Ready, f.manifest.binding, deadline))
                    kotlin.test.assertIs<ConfinedHelperPreparation.Rejected>(result.get(2, TimeUnit.SECONDS))
                    assertTrue(!session.retired)
                    f.plan.validate()
                    session.retire(ConfinedDeadline.mint(f.native) { 5_000_000_000 })
                    assertTrue(session.retired)
                    assertEquals(1, f.reaps.get())
                    f.plan.validate()
                } finally {
                    thread.interrupt()
                    thread.join(6000)
                    check(!thread.isAlive)
                }
            }
        }
    }

    @Test
    fun `parent retirement refuses stale binding deadline and acquired helper incarnation`() {
        val corruptions = listOf<(Frame.Retired) -> Frame>(
            { it.copy(binding = it.binding.copy(manifestDigest = "0".repeat(64))) },
            { it.copy(deadline = ConfinedDeadline(it.deadline.nanos - 1)) },
            { it.copy(helperPid = Pid(it.helperPid.value + 1)) },
            { it.copy(helperStartTicks = it.helperStartTicks + 1) },
        )
        corruptions.forEachIndexed { index, corrupt ->
            RelayFixture(Files.createDirectory(directory.resolve("receipt-$index"))).use { f ->
                var reject = true
                val endpoint = f.Endpoint { request ->
                    val receipt = Frame.Retired(request.binding, StopReason.Cancel, f.child.pid, f.child.startTimeTicks, request.deadline)
                    if (reject) corrupt(receipt) else receipt
                }
                endpoint.use {
                    val retained = CompletableFuture<ConfinedHelperSession>()
                    val result = SupervisorInstaller.prepareConfinedHelper(f.plan, endpoint.context, f.native, ConfinedDeadline.mint(f.native) { 5_000_000_000 }, { retained.complete(it) }, { true })
                    kotlin.test.assertIs<ConfinedHelperPreparation.Rejected>(result)
                    val session = retained.get(1, TimeUnit.SECONDS)
                    assertFails { session.retire(ConfinedDeadline.mint(f.native) { 5_000_000_000 }) }
                    assertTrue(!session.retired, "Untrusted receipt cannot release original resources")
                    f.plan.validate()
                    reject = false
                    session.retire(ConfinedDeadline.mint(f.native) { 5_000_000_000 })
                    assertTrue(session.retired)
                    f.plan.validate()
                }
            }
        }
    }

    @Test
    fun `parent exhausted preparation returns rejection with the registered session still reachable for retirement`() {
        RelayFixture(directory).use { f ->
            f.Endpoint().use { endpoint ->
                val retained = CompletableFuture<ConfinedHelperSession>()
                val result = SupervisorInstaller.prepareConfinedHelper(f.plan, endpoint.context, f.native, ConfinedDeadline(1), { retained.complete(it) })
                val rejection = kotlin.test.assertIs<ConfinedHelperPreparation.Rejected>(result)
                assertEquals(ConfinedRejectReason.Timeout, rejection.reason)
                f.plan.validate()
                val session = retained.get(1, TimeUnit.SECONDS)
                assertTrue(!session.retired)
                session.retire(ConfinedDeadline.mint(f.native) { 5_000_000_000 })
                assertTrue(session.retired)
                assertEquals(1, f.reaps.get())
            }
        }
    }

    @Test
    fun `parent authentication preserves native permission errno before any setup or root transfer`() {
        RelayFixture(directory).use { f ->
            f.Endpoint().use { endpoint ->
                for (errno in listOf(1, 13)) {
                    val native = object : NativeEngine by f.native {
                        override val raw = object : RawSyscallOperations by f.native.raw {
                            override fun syscall(
                                nr: Long,
                                a1: NativeArg,
                                a2: NativeArg,
                                a3: NativeArg,
                                a4: NativeArg,
                                a5: NativeArg,
                                a6: NativeArg,
                            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                                if (nr == Arch.current()[Syscall.GETSOCKOPT].toLong()) LinuxNative.SyscallResult.Error(errno, -1L) else f.native.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
                        }
                    }
                    val retained = CompletableFuture<ConfinedHelperSession>()
                    val result = SupervisorInstaller.prepareConfinedHelper(f.plan, endpoint.context, native, ConfinedDeadline.mint(native) { 5_000_000_000 }, { retained.complete(it) })
                    val rejection = kotlin.test.assertIs<ConfinedHelperPreparation.Rejected>(result)
                    assertEquals(ConfinedRejectReason.Permission, rejection.reason)
                    assertEquals(errno, kotlin.test.assertIs<ConfinedHelperRejection>(rejection.cause).errno)
                    assertTrue(!retained.get(1, TimeUnit.SECONDS).retired)
                    assertEquals(null, f.helper.pollFrame(ConfinedDeadline.mint(f.native) { 1_000_000_000 }))
                    f.plan.validate()
                }
            }
        }
    }

    @Test
    fun `control relays roots and read receipts through the shared helper stages before retirement`() {
        RelayFixture(directory).use { f ->
            val connection = f.connect()
            val setupDeadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
            f.setup(connection, setupDeadline)
            val deadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
            val binding = f.manifest.binding
            val request = ConfinedReadRequest(binding, 1, f.manifest.capabilities[0].purpose, 0, "support.jar")
            val read = Frame.Read(request, deadline)
            connection.parent.sendFrame(read)
            assertEquals(read, f.helper.receiveFrame(deadline).frame)
            val opened = Frame.Result(ResultTag.Opened, binding, 1, deadline)
            val expected = Frame.Result(ResultTag.Expected, binding, 1, deadline)
            val received = Frame.Result(ResultTag.Received, binding, 1, deadline)
            f.helper.sendFrame(opened)
            assertEquals(expected, f.helper.receiveFrame(deadline).frame)
            NativeArena.ofConfined().use { arena ->
                val descriptor = f.native.fileSystem
                    .open(arena.allocateFrom(f.roots[1].requested.toString()), OpenFlags(0x80000))
                    .getFdOrThrow("control result", FileDescriptorRole.Generic)
                SupervisorOwnedFd(descriptor, f.native.fileSystem).retireAfter { result ->
                    f.helper.sendDescriptor(result, deadline)
                    assertEquals(opened, connection.parent.receiveFrame(deadline).frame)
                    connection.parent.sendFrame(expected)
                    connection.parent.receiveDescriptor(deadline).retireAfter { quarantine ->
                        assertEquals(f.observations.observeReadable(descriptor, f.native), f.observations.observeReadable(quarantine.handle, f.native))
                        assertEquals(null, f.helper.pollFrame(deadline), "No helper receipt before parent receipt")
                        assertEquals(null, connection.parent.pollFrame(deadline), "No parent DONE before helper close")
                        connection.parent.sendFrame(received)
                        assertEquals(received, f.helper.receiveFrame(deadline).frame)
                        result.retire()
                        val done = Frame.Result(ResultTag.Done, binding, 1, deadline)
                        f.helper.sendFrame(done)
                        assertEquals(done, connection.parent.receiveFrame(deadline).frame)
                    }
                }
            }
            val cleanupDeadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
            connection.parent.sendFrame(Frame.Control(ControlTag.Retire, binding, cleanupDeadline))
            assertEquals(Frame.Retired(binding, StopReason.Normal, f.child.pid, f.child.startTimeTicks, cleanupDeadline), connection.parent.receiveFrame(cleanupDeadline).frame)
            assertEquals(PreludeOutcome.Handled, connection.loopEnded.get(2, TimeUnit.SECONDS))
            assertEquals(1, f.reaps.get())
        }
    }

    private class PollForwardingSync {
        val forwarding = CountDownLatch(1)
        val allowForwarding = CountDownLatch(1)
        val forwarded = CountDownLatch(1)
        val polling = CountDownLatch(1)
        val allowPoll = CountDownLatch(1)
        val armed = AtomicBoolean()

        fun releaseAll() {
            allowForwarding.countDown()
            allowPoll.countDown()
        }
    }

    @Test
    fun `control accepts a valid receipt when forwarding completes during poll`() {
        val sync = PollForwardingSync()
        try {
            RelayFixture(
                directory,
                decorateNative = { real ->
                    object : NativeEngine by real {
                        override val raw = object : RawSyscallOperations by real.raw {
                            override fun poll(
                                fds: ManagedSegment,
                                nfds: Long,
                                timeout: Int,
                            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                                if (Thread.currentThread().name == "confined-control-fixture" && sync.armed.compareAndSet(true, false)) {
                                    sync.polling.countDown()
                                    check(sync.allowPoll.await(2, TimeUnit.SECONDS))
                                }
                                return real.raw.poll(fds, nfds, timeout)
                            }
                        }
                    }
                },
                beforeForwarded = {
                    sync.forwarding.countDown()
                    check(sync.allowForwarding.await(2, TimeUnit.SECONDS))
                },
                afterForwarded = { sync.forwarded.countDown() },
            ).use { f ->
                verifyForwardedReceiptDuringPoll(f, sync)
            }
        } finally {
            sync.releaseAll()
        }
    }

    private fun verifyForwardedReceiptDuringPoll(
        f: RelayFixture,
        sync: PollForwardingSync,
    ) {
        val connection = f.connect()
        f.setup(connection, ConfinedDeadline.mint(f.native) { 5_000_000_000 })
        val deadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
        val binding = f.manifest.binding
        val read = Frame.Read(ConfinedReadRequest(binding, 1, f.manifest.capabilities[0].purpose, 0, "support.jar"), deadline)
        connection.parent.sendFrame(read)
        assertEquals(read, f.helper.receiveFrame(deadline).frame)
        val opened = Frame.Result(ResultTag.Opened, binding, 1, deadline)
        val expected = Frame.Result(ResultTag.Expected, binding, 1, deadline)
        f.helper.sendFrame(opened)
        assertEquals(expected, f.helper.receiveFrame(deadline).frame)
        NativeArena.ofConfined().use { arena ->
            val descriptor = f.native.fileSystem
                .open(arena.allocateFrom(f.roots[1].requested.toString()), OpenFlags(0x80000))
                .getFdOrThrow("ordering result", FileDescriptorRole.Generic)
            SupervisorOwnedFd(descriptor, f.native.fileSystem).retireAfter { result ->
                f.helper.sendDescriptor(result, deadline)
                assertEquals(opened, connection.parent.receiveFrame(deadline).frame)
                connection.parent.sendFrame(expected)
                exchangeForwardedReceipt(f, connection, descriptor, result, binding, deadline, sync)
            }
        }
    }

    private fun exchangeForwardedReceipt(
        f: RelayFixture,
        connection: RelayFixture.Connection,
        descriptor: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        result: SupervisorOwnedFd,
        binding: ConfinedBinding,
        deadline: ConfinedDeadline,
        sync: PollForwardingSync,
    ) {
        val received = Frame.Result(ResultTag.Received, binding, 1, deadline)
        connection.parent.receiveDescriptor(deadline).retireAfter { actual ->
            assertEquals(f.observations.observeReadable(descriptor, f.native), f.observations.observeReadable(actual.handle, f.native))
            assertTrue(sync.forwarding.await(2, TimeUnit.SECONDS))
            sync.armed.set(true)
            assertTrue(sync.polling.await(2, TimeUnit.SECONDS))
            connection.parent.sendFrame(received)
            sync.allowForwarding.countDown()
            assertTrue(sync.forwarded.await(2, TimeUnit.SECONDS))
            sync.allowPoll.countDown()
            val helperReceipt = receiveHelperReceiptOrFail(f, connection, deadline)
            assertEquals(received, helperReceipt)
            result.retire()
            val done = Frame.Result(ResultTag.Done, binding, 1, deadline)
            f.helper.sendFrame(done)
            assertEquals(done, connection.parent.receiveFrame(deadline).frame)
        }
    }

    private fun receiveHelperReceiptOrFail(
        f: RelayFixture,
        connection: RelayFixture.Connection,
        deadline: ConfinedDeadline,
    ): Frame =
        try {
            f.helper.receiveFrame(deadline).frame
        } catch (failure: Exception) {
            try {
                connection.loopEnded.get(1, TimeUnit.SECONDS)
            } catch (controlFailure: java.util.concurrent.ExecutionException) {
                val cause = controlFailure.cause ?: controlFailure
                if (cause !== failure) cause.addSuppressed(failure)
                throw cause
            }
            throw failure
        }

    @Test
    fun `idle control observes helper IO failure without waiting for another parent frame`() {
        RelayFixture(directory).use { f ->
            val old = f.connect(holdClose = true)
            f.setup(old, ConfinedDeadline.mint(f.native) { 5_000_000_000 })
            f.loseHelper()
            val failed = assertFailsWith<java.util.concurrent.ExecutionException> { old.loopEnded.get(2, TimeUnit.SECONDS) }
            kotlin.test.assertIs<IOException>(failed.cause)
            old.closeAllowed.countDown()
            old.closed.get(2, TimeUnit.SECONDS)
            val reconnect = f.connect()
            val deadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
            reconnect.start(Frame.Control(ControlTag.Retire, f.manifest.binding, deadline))
            assertEquals(Frame.Retired(f.manifest.binding, StopReason.Failure, f.child.pid, f.child.startTimeTicks, deadline), reconnect.parent.receiveFrame(deadline).frame)
            assertEquals(1, f.reaps.get())
        }
    }

    @Test
    fun `cleanup reconnect waits for old accepted socket release and retains every finite stop reason`() {
        for (reason in StopReason.entries) {
            val path = Files.createDirectory(directory.resolve(reason.name))
            RelayFixture(path).use { f ->
                val old = f.connect(holdClose = true)
                val setupDeadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
                f.setup(old, setupDeadline)
                val stopDeadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
                old.parent.sendFrame(Frame.Stop(ConfinedHelperProtocol.StopTag.Stop, f.manifest.binding, reason, stopDeadline))
                assertEquals(PreludeOutcome.Handled, old.loopEnded.get(2, TimeUnit.SECONDS))
                val reconnect = f.connect(holdClose = true)
                val deadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
                reconnect.start(Frame.Control(ControlTag.Retire, f.manifest.binding, deadline))
                assertEquals(null, reconnect.parent.pollFrame(deadline), "RETIRED overtook old accepted socket cleanup")
                val failure = IOException("controlled old socket pre-dispatch close failure")
                f.control.connectionClosed(old.accepted, SeccompCleanupOutcome.Incomplete(listOf(failure), listOf(old.accepted)))
                val rejected = assertFailsWith<java.util.concurrent.ExecutionException> { reconnect.loopEnded.get(2, TimeUnit.SECONDS) }
                kotlin.test.assertSame(failure, rejected.cause)
                assertEquals(null, reconnect.parent.pollFrame(deadline), "Incomplete cleanup was treated as release")
                val repeated = f.connect(holdClose = true)
                val retryDeadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
                repeated.start(Frame.Control(ControlTag.Retire, f.manifest.binding, retryDeadline))
                assertEquals(Frame.Retired(f.manifest.binding, reason, f.child.pid, f.child.startTimeTicks, retryDeadline), repeated.parent.receiveFrame(retryDeadline).frame)
                old.closed.get(2, TimeUnit.SECONDS)
                assertEquals(1, f.retries.get())
                assertEquals(1, f.reaps.get())
            }
        }
    }

    @Test
    fun `cleanup reconnect cancels a claimed read but waits for its old conversation to close`() {
        RelayFixture(directory).use { f ->
            val old = f.connect(holdClose = true)
            f.setup(old, ConfinedDeadline.mint(f.native) { 5_000_000_000 })
            val deadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
            val binding = f.manifest.binding
            val read = Frame.Read(ConfinedReadRequest(binding, 1, f.manifest.capabilities[0].purpose, 0, "support.jar"), deadline)
            old.parent.sendFrame(read)
            assertEquals(read, f.helper.receiveFrame(deadline).frame)
            val opened = Frame.Result(ResultTag.Opened, binding, 1, deadline)
            f.helper.sendFrame(opened)
            assertEquals(Frame.Result(ResultTag.Expected, binding, 1, deadline), f.helper.receiveFrame(deadline).frame)
            NativeArena.ofConfined().use { arena ->
                val descriptor = f.native.fileSystem
                    .open(arena.allocateFrom(f.roots[1].requested.toString()), OpenFlags(0x80000))
                    .getFdOrThrow("claimed control result", FileDescriptorRole.Generic)
                SupervisorOwnedFd(descriptor, f.native.fileSystem).retireAfter { result ->
                    f.helper.sendDescriptor(result, deadline)
                    assertEquals(opened, old.parent.receiveFrame(deadline).frame)
                    val reconnect = f.connect(holdClose = true)
                    val cleanupDeadline = ConfinedDeadline.mint(f.native) { 5_000_000_000 }
                    reconnect.start(Frame.Control(ControlTag.Retire, binding, cleanupDeadline))
                    assertEquals(null, reconnect.parent.pollFrame(cleanupDeadline), "Claimed old conversation still owns native I/O")
                    assertFailsWith<java.util.concurrent.CancellationException> { old.loopEnded.get(2, TimeUnit.SECONDS) }
                    assertEquals(null, reconnect.parent.pollFrame(cleanupDeadline), "Loop termination is not accepted-socket release")
                    old.closeAllowed.countDown()
                    old.closed.get(2, TimeUnit.SECONDS)
                    assertEquals(Frame.Retired(binding, StopReason.Cancel, f.child.pid, f.child.startTimeTicks, cleanupDeadline), reconnect.parent.receiveFrame(cleanupDeadline).frame)
                    assertEquals(1, f.reaps.get())
                    assertTrue(descriptor.isLiveForIo(), "Synthetic helper's distinct result owner belongs to the test")
                }
            }
        }
    }
}
