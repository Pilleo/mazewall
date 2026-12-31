package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperJob.Command
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.ControlTag
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.ResultTag
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.RootTag
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import dev.mazewall.ffi.enforcer.networking.SupervisorHelperCredentials
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.subprocess.ChildStdio
import dev.mazewall.platform.subprocess.InheritedChildLaunchSpec
import dev.mazewall.platform.subprocess.InheritedFdChildProcess
import dev.mazewall.platform.subprocess.NativeChildHandle
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

/** Abstraction over a spawned helper child with an inherited FD 3 `AF_UNIX` `SOCK_STREAM`. */
internal interface HelperChildProcess {
    val pid: Long
    val processHandle: ProcessHandle
    val controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>
    val inputStream: InputStream?
    val outputStream: OutputStream?

    fun isAlive(): Boolean

    fun terminate()
}

private class NativeHelperChild(
    private val handle: NativeChildHandle,
) : HelperChildProcess {
    override val pid: Long get() = handle.pid.toLong()
    override val processHandle: ProcessHandle
        get() = requireNotNull(handle.reaper.processHandle) { "Missing ProcessHandle for helper pid ${handle.pid}" }
    override val controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>
        get() = handle.controlSocket
    override val inputStream: InputStream? get() = handle.stdoutStream
    override val outputStream: OutputStream? get() = handle.stdinStream

    override fun isAlive(): Boolean = handle.isAlive()

    override fun terminate() {
        var interrupted = false
        val retirement = ResourceRetirement()
        retirement.attempt { handle.stdinStream?.close() }
        retirement.attempt { handle.stdoutStream?.close() }
        retirement.attempt { handle.stderrStream?.close() }
        handle.signalKill()
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(REAP_TIMEOUT_SECONDS)
        try {
            while (handle.isAlive()) {
                val left = deadline - System.nanoTime()
                check(left > 0) { "Socket helper could not be reaped" }
                try {
                    val _ = handle.awaitExit(TimeUnit.NANOSECONDS.toMillis(left).coerceAtLeast(1L))
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
        retirement.finish()
    }

    private companion object {
        const val REAP_TIMEOUT_SECONDS = 5L
    }
}

/** One reusable independent JVM; killing it interrupts native accept/connect without changing OFD flags. */
internal class SocketHelperProcess internal constructor(
    private val child: HelperChildProcess,
    private val channel: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val native: NativeEngine = LinuxNative.snapshot(),
    private val confined: ConfinedStartup? = null,
    private val observations: HelperSecurityObservation = HelperSecurityObservation(),
) : SocketHelper {
    internal data class ConfinedStartup(
        val parent: HelperSecurityObservation.Observation,
        val child: HelperSecurityObservation.Observation,
    ) {
        fun requireCommon() {
            parent.time.requireCommon(child.time)
            check(parent.ancestry.canonical == child.ancestry.canonical) { "Helper startup ancestry differs" }
        }
    }

    /** Exact acquired child identity; [retire] remains responsible for physical retirement. */
    internal val processHandle: ProcessHandle
        get() = child.processHandle

    override val confinedIdentity: ProcessIdentity? get() = confined?.child?.identity

    private val lifetime =
        SocketHelperLifetime(
            reap = child::terminate,
            closeChannel = { channel.close(native.fileSystem) },
        )

    // SUPPRESSION-RATIONALE: [host-boundary] Non-owning wrappers over helper stdio pipes; child.terminate() owns pipe lifecycle.
    @Suppress("MissingUseCall")
    private val input = if (confined == null) DataInputStream(requireNotNull(child.inputStream)) else null

    // SUPPRESSION-RATIONALE: [host-boundary] Non-owning wrappers over helper stdio pipes; child.terminate() owns pipe lifecycle.
    @Suppress("MissingUseCall")
    private val output = if (confined == null) DataOutputStream(requireNotNull(child.outputStream)) else null

    override fun runConfined(exchange: ConfinedHelperJob) {
        checkNotNull(confined) { "Legacy helper cannot run a confined session" }
        lifetime.runConfinedIo {
            val transport =
                ConfinedHelperChannel(
                    native,
                    channel,
                    {
                        exchange.checkActive(ConfinedDeadline.now(native))
                        !lifetime.accepting
                    },
                    { child.isAlive() },
                )
            val io =
                ConfinedHelperProcessIo(
                    transport,
                    exchange,
                    ::validateConfinedSetup,
                    { capability, owner ->
                        check(observations.observeRoot(owner.handle) == capability.identity) { "Transferred helper root differs from manifest" }
                    },
                    { request, owner ->
                        when (request.purpose) {
                            HelperPurpose.Application ->
                                check(observations.observeReadable(owner.handle, native).isNotEmpty())
                            HelperPurpose.ApplicationWrite ->
                                check(observations.observeWritable(owner.handle, native).isNotEmpty())
                            HelperPurpose.RuntimeSupport -> {
                                val key = observations.observeReadable(owner.handle, native)
                                check(
                                    key ==
                                        exchange.manifest.capabilities[request.index]
                                            .identity.key,
                                ) { "Helper support result identity mismatch" }
                            }
                        }
                    },
                )
            while (true) {
                exchange.checkActive(ConfinedDeadline.now(native))
                val ticket = exchange.poll(ConfinedDeadline.now(native))
                if (ticket != null) {
                    io.execute(ticket)
                } else {
                    check(transport.pollFrame(exchange.operationDeadline) == null) { "Unsolicited helper response" }
                }
            }
        }
    }

    private fun validateConfinedSetup(manifest: ConfinedManifest) {
        val startup = requireNotNull(confined)
        ConfinedHelperRejection.classifyObservation {
            val parent = observations.observeAncestry(startup.parent.identity.pid, native.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
            val observedChild = observations.observeAncestry(startup.child.identity.pid, Tid(startup.child.identity.pid.value), HelperSecurityObservation.Lineage.Bootstrap)
            check(parent.identity == startup.parent.identity && observedChild.identity == startup.child.identity)
            startup.parent.time.requireCommon(parent.time)
            parent.time.requireCommon(observedChild.time)
            check(parent.ancestry.canonical == startup.parent.ancestry.canonical && observedChild.ancestry.canonical == startup.child.ancestry.canonical)
            check(parent.ancestry.canonical == observedChild.ancestry.canonical)
            observations.requireSetupOwner(manifest, parent)
        }
    }

    // SUPPRESSION-RATIONALE: Every private frame identity and descriptor receipt is checked before handoff; distinct failures retain their protocol boundary.
    override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
        check(confined == null) { "Confined helper refuses legacy authority" }
        val input = requireNotNull(input)
        val output = requireNotNull(output)
        check(lifetime.accepting) { "Socket helper is stopping or closed" }
        val notification = job.notification
        output.writeByte(TraceeAuthorityProtocol.OPERATION)
        TraceeAuthorityProtocol.writeRequest(output, notification, job.bypassRoots)
        requireMatchingNotificationId(input, notification.id, "Authority snapshot identity mismatch")
        job.prepared.complete(TraceeAuthorityProtocol.readSnapshot(input))
        val decision = job.decision.get(job.deadline.remainingMillis().toLong(), TimeUnit.MILLISECONDS)
        TraceeAuthorityProtocol.writeDecision(output, decision)
        requireMatchingNotificationId(input, notification.id, "Authority result identity mismatch")
        return TraceeAuthorityProtocol.readEffect(input) {
            receiveAuthorityDescriptor()
        }
    }

    private fun requireMatchingNotificationId(
        input: DataInputStream,
        expectedId: Long,
        errorMessage: String,
    ) {
        if (input.readLong() != expectedId) {
            throw IOException(errorMessage)
        }
    }

    private fun receiveAuthorityDescriptor(): SupervisorOwnedFd {
        val fd = RealSocketManager.recvDescriptor(channel, FileDescriptorRole.Generic) ?: throw IOException("Missing authority descriptor")
        return SupervisorOwnedFd(fd, native.fileSystem)
    }

    override fun execute(
        operation: SocketOperation,
        socket: SupervisorOwnedFd,
    ): SocketHelperResult {
        check(confined == null) { "Confined helper refuses legacy socket operations" }
        val input = requireNotNull(input)
        val output = requireNotNull(output)
        check(lifetime.accepting) { "Socket helper is stopping or closed" }
        SocketHelperProtocol.writeOperation(output, operation)
        if (!RealSocketManager.sendDescriptor(channel, socket.handle)) throw IOException("Helper descriptor send failed")
        return SocketHelperProtocol.readResult(input) {
            val fd = RealSocketManager.recvDescriptor(channel, FileDescriptorRole.Generic) ?: throw IOException("Missing accepted descriptor")
            SupervisorOwnedFd(fd, native.fileSystem)
        }
    }

    override fun retire() = lifetime.retire()

    companion object {
        fun startConfined(
            classpath: String? = null,
            observations: HelperSecurityObservation = HelperSecurityObservation(),
            retainOnIncompleteReap: (SocketHelper) -> Unit = {},
            launch: ((InheritedChildLaunchSpec) -> HelperChildProcess)? = null,
        ): SocketHelperProcess {
            check(!Thread.currentThread().isVirtual) { "Confined helper must start on a platform thread" }
            val helperModule =
                SocketHelperMain::class.java.module
                    .takeIf { it.isNamed }
                    ?.name
            if (classpath == null && helperModule != null) {
                val mp = System.getProperty("jdk.module.path").orEmpty()
                require(
                    mp.isNotEmpty() &&
                        mp.split(File.pathSeparator).all {
                            it.isNotEmpty() && Files.isRegularFile(Path.of(it))
                        },
                ) { "Confined runtime needs exact module path files" }
                return start(
                    confinedClasspath = null,
                    confinedModulePath = mp,
                    confinedMainModule = helperModule,
                    observations = observations,
                    retainOnIncompleteReap = retainOnIncompleteReap,
                    launch = launch,
                )
            }
            val resolvedClasspath = classpath ?: System.getProperty("java.class.path")
            require(
                resolvedClasspath.split(File.pathSeparator).all {
                    it.isNotEmpty() && Files.isRegularFile(Path.of(it))
                },
            ) { "Confined runtime needs exact classpath files" }
            return start(
                confinedClasspath = resolvedClasspath,
                observations = observations,
                retainOnIncompleteReap = retainOnIncompleteReap,
                launch = launch,
            )
        }

        fun start(retainOnIncompleteReap: (SocketHelper) -> Unit = {}): SocketHelperProcess = start(confinedClasspath = null, retainOnIncompleteReap = retainOnIncompleteReap)

        internal fun spawnNativeChild(
            spec: InheritedChildLaunchSpec,
            native: NativeEngine = LinuxNative.snapshot(),
        ): HelperChildProcess = NativeHelperChild(InheritedFdChildProcess.spawnStream(native, SubprocessEpollPoller.shared(), spec))

        private fun helperLaunchCommand(
            mainArgs: List<String>,
            confinedClasspath: String?,
            confinedModulePath: String?,
            confinedMainModule: String?,
        ): List<String> {
            val rawModulePath =
                if (confinedMainModule != null) {
                    confinedModulePath ?: System.getProperty("jdk.module.path")
                } else {
                    confinedModulePath
                }
            return JvmChildProcess.commandLine(
                JvmChildSpec(
                    SocketHelperMain::class.java.name,
                    mainArgs,
                    javaAgents = JavaAgentSelection.None,
                    classpath = if (confinedMainModule != null) null else confinedClasspath,
                    modulePath = rawModulePath
                        ?.split(java.io.File.pathSeparator)
                        ?.filter(String::isNotBlank)
                        ?.map(java.nio.file.Path::of)
                        .orEmpty(),
                    nativeAccessModules = if (confinedMainModule != null) listOf("dev.mazewall.platform") else emptyList(),
                    mainModule = confinedMainModule,
                    extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS,
                ),
            )
        }

        @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Rolls back startup owners and reports incomplete reap via typed callback.
        private fun start(
            confinedClasspath: String?,
            confinedModulePath: String? = null,
            confinedMainModule: String? = null,
            observations: HelperSecurityObservation = HelperSecurityObservation(),
            retainOnIncompleteReap: (SocketHelper) -> Unit = {},
            launch: ((InheritedChildLaunchSpec) -> HelperChildProcess)? = null,
        ): SocketHelperProcess {
            val isConfined = confinedClasspath != null || confinedMainModule != null
            val native = LinuxNative.snapshot()
            val parentPid = ProcessHandle.current().pid()
            var child: HelperChildProcess? = null
            var channel: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
            try {
                val mainArgs =
                    listOf(SocketHelperMain.FD3_ARG, parentPid.toString()) +
                        if (!isConfined) emptyList() else listOf(SocketHelperMain.CONFINED_ARG)
                val command =
                    helperLaunchCommand(
                        mainArgs = mainArgs,
                        confinedClasspath = confinedClasspath,
                        confinedModulePath = confinedModulePath,
                        confinedMainModule = confinedMainModule,
                    )
                val spec =
                    InheritedChildLaunchSpec(
                        executablePath = command[0],
                        argv = command,
                        stdin = if (!isConfined) ChildStdio.Pipe else ChildStdio.DevNull,
                        stdout = if (!isConfined) ChildStdio.Pipe else ChildStdio.DevNull,
                        stderr = ChildStdio.DevNull,
                    )
                val parent =
                    if (!isConfined) {
                        null
                    } else {
                        val pid = Pid(parentPid.toInt())
                        val bootstrap = observations.observeAncestry(pid, Tid(pid.value), HelperSecurityObservation.Lineage.Bootstrap)
                        observations.observeAncestry(pid, native.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap).also { actual ->
                            bootstrap.time.requireCommon(actual.time)
                            check(bootstrap.identity == actual.identity && bootstrap.ancestry.canonical == actual.ancestry.canonical) {
                                "Helper spawning thread differs from bootstrap"
                            }
                        }
                    }
                val spawned =
                    launch?.invoke(spec)
                        ?: NativeHelperChild(InheritedFdChildProcess.spawnStream(native, SubprocessEpollPoller.shared(), spec))
                child = spawned
                channel = spawned.controlSocket
                // On Linux socketpair(2), SO_PEERCRED records the creator (parent) PID on both ends.
                SupervisorHelperCredentials.verify(native, channel, parentPid)
                val confined =
                    parent?.let {
                        val childPid = Pid(spawned.pid.toInt())
                        val observedChild = observations.observeAncestry(childPid, Tid(childPid.value), HelperSecurityObservation.Lineage.Bootstrap)
                        ConfinedStartup(it, observedChild).also(ConfinedStartup::requireCommon)
                    }
                return SocketHelperProcess(spawned, channel, native, confined, observations)
            } catch (failure: Throwable) {
                rollbackStartup(failure, child, channel, native, retainOnIncompleteReap)
            }
        }

        internal fun rollbackStartup(
            failure: Throwable,
            child: HelperChildProcess?,
            channel: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
            native: NativeEngine,
            retainOnIncompleteReap: (SocketHelper) -> Unit,
        ): Nothing {
            val lifetime =
                SocketHelperLifetime(
                    reap = { child?.terminate() },
                    closeChannel = { channel?.close(native.fileSystem) },
                )
            val retirement = ResourceRetirement()
            retirement.attempt(lifetime::retire)
            val cleanup = ResourceRetirement().apply { record(failure) }
            retirement.failure?.let { incomplete ->
                cleanup.attempt { throw incomplete }
                retainOnIncompleteReap(RetainedStartupHelper(lifetime))
            }
            cleanup.finish()
            throw failure
        }
    }
}

private class RetainedStartupHelper(
    private val lifetime: SocketHelperLifetime,
) : SocketHelper {
    override fun execute(
        operation: SocketOperation,
        socket: SupervisorOwnedFd,
    ): SocketHelperResult = error("Socket helper startup failed; only retirement is permitted")

    override fun retire() = lifetime.retire()
}

/** The retained pool job alone executes these helper-socket effects. */
internal class ConfinedHelperProcessIo(
    private val channel: ConfinedHelperChannel,
    private val exchange: ConfinedHelperJob,
    private val validateSetup: (ConfinedManifest) -> Unit,
    private val validateRoot: (HelperCapability, SupervisorOwnedFd) -> Unit,
    private val validateResult: (ConfinedReadRequest, SupervisorOwnedFd) -> Unit,
) {
    fun execute(ticket: ConfinedHelperJob.Ticket) {
        val binding = exchange.manifest.binding
        when (val command = ticket.command) {
            is Command.BeginSetup -> {
                validateSetup(command.manifest)
                channel.sendFrame(Frame.Setup(command.manifest, command.deadline))
                expect(Frame.Control(ControlTag.SetupAccepted, binding, command.deadline))
                exchange.acknowledge(ticket, ConfinedStage.SetupAccepted(binding))
            }
            is Command.OfferRoot -> {
                validateRoot(exchange.manifest.capabilities[command.index], command.owner)
                channel.sendFrame(Frame.Root(RootTag.Offer, binding, command.index, command.deadline))
                expect(Frame.Root(RootTag.Expected, binding, command.index, command.deadline))
                channel.sendDescriptor(command.owner, command.deadline)
                expect(Frame.Root(RootTag.Received, binding, command.index, command.deadline))
                command.owner.retire()
                exchange.acknowledge(ticket, ConfinedStage.RootAdopted(binding, command.index))
            }
            is Command.FinishSetup -> {
                channel.sendFrame(Frame.Root(RootTag.Complete, binding, command.count, command.deadline))
                expect(Frame.Control(ControlTag.Ready, binding, command.deadline))
                exchange.ready(ticket)
            }
            is Command.BeginRead -> read(ticket, command)
            is Command.ResultForwarded -> exchange.acknowledge(ticket, ConfinedStage.Forwarded(binding, command.id))
            is Command.UpstreamReceived -> exchange.acknowledge(ticket, ConfinedStage.UpstreamAccepted(binding, command.id))
            is Command.IntermediateClosed -> {
                exchange.acknowledge(ticket, ConfinedStage.IntermediateCommitted(binding, command.id))
                commit(command.id, command.deadline)
            }
            is Command.Cancel -> exchange.cancel(command.cause)
        }
    }

    private fun read(
        ticket: ConfinedHelperJob.Ticket,
        command: Command.BeginRead,
    ) {
        val request = command.request
        val deadline = command.deadline
        channel.sendFrame(Frame.Read(request, deadline))
        val response = receive(deadline)
        if (response is Frame.Denied) {
            check(response.binding == request.binding && response.id == request.id && response.deadline == deadline) { "Confined denial identity mismatch" }
            exchange.denied(ticket, response.errno)
            return
        }
        check(response == Frame.Result(ResultTag.Opened, request.binding, request.id, deadline)) { "Confined OPENED identity mismatch" }
        channel.sendFrame(Frame.Result(ResultTag.Expected, request.binding, request.id, deadline))
        val owner = channel.receiveDescriptor(deadline)
        var transferred = false
        try {
            validateResult(request, owner)
            transferred = true
            exchange.quarantine(ticket, owner)
        } finally {
            if (!transferred) owner.retire()
        }
        when (requireNotNull(ticket.read).delivery) {
            ConfinedDelivery.Direct -> commit(request.id, deadline)
            ConfinedDelivery.Relay -> Unit
        }
    }

    private fun commit(
        id: Long,
        deadline: ConfinedDeadline,
    ) {
        exchange.commitResult(id, deadline)
        channel.sendFrame(Frame.Result(ResultTag.Received, exchange.manifest.binding, id, deadline))
        expect(Frame.Result(ResultTag.Done, exchange.manifest.binding, id, deadline))
        exchange.done(id, deadline)
    }

    private fun expect(expected: Frame) {
        check(receive(expected.deadline) == expected) { "Confined helper response phase or identity mismatch" }
    }

    private fun receive(deadline: ConfinedDeadline): Frame {
        val frame = channel.receiveFrame(deadline).frame
        if (frame is Frame.Rejected) {
            check(frame.binding == exchange.manifest.binding && frame.deadline == deadline) { "Confined rejection identity mismatch" }
            throw ConfinedHelperRejection(frame.reason, frame.errno)
        }
        return frame
    }
}
