package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import dev.mazewall.ffi.enforcer.networking.SupervisorHelperCredentials
import dev.mazewall.ffi.enforcer.networking.helperValue
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.subprocess.ParentPidfd
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock

internal sealed interface ConfinedHelperPreparation {
    data class Ready(
        val binding: ConfinedBinding,
        val session: ConfinedHelperSession,
    ) : ConfinedHelperPreparation

    data class Rejected(
        val reason: ConfinedRejectReason,
        val cause: Throwable,
    ) : ConfinedHelperPreparation
}

internal class ConfinedHelperSession(
    private val plan: PreparedHelperReadPlan,
    private val context: SupervisorContext,
    private val native: NativeEngine,
    private val cancelled: () -> Boolean,
    private val observations: HelperSecurityObservation = HelperSecurityObservation(),
) {
    private class ActiveConnection(
        val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        val channel: ConfinedHelperChannel,
    )

    private sealed interface State {
        data object Unprepared : State

        data object Preparing : State

        class Ready(
            val connection: ActiveConnection,
        ) : State

        data object Stopped : State

        class ReceiptRecorded(
            val receipt: ConfinedHelperProtocol.Frame.Retired,
        ) : State

        class Retired(
            val receipt: ConfinedHelperProtocol.Frame.Retired,
        ) : State
    }

    private val lock = ReentrantLock()
    private val stopping = AtomicBoolean()

    private val stateLock = Any()
    private var activeLiveOps = 0
    private var drainLatch: CountDownLatch? = null

    @Volatile private var state: State = State.Unprepared
    val retired: Boolean get() = state is State.Retired
    internal val retiredReceiptForTest: ConfinedHelperProtocol.Frame.Retired?
        get() = (state as? State.Retired)?.receipt

    internal fun readyChannel(): ConfinedHelperChannel =
        synchronized(stateLock) {
            check(!stopping.get()) { "Confined helper is stopping" }
            val ready = checkNotNull(state as? State.Ready) { "Confined helper is not Ready" }
            ready.connection.channel
        }

    internal fun matchesOriginal(
        plan: PreparedHelperReadPlan,
        context: SupervisorContext,
    ): Boolean = this.plan === plan && this.context === context

    internal fun authenticateLiveSocket(target: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        withLivePin(
            notReadyMessage = "Confined helper is not Ready",
            stoppedMessage = "Confined helper was stopped",
        ) {
            plan.validateDescriptors()
            authenticate(target)
        }
    }

    internal fun sendAuthenticatedLivePrelude(
        target: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        bytes: ByteArray,
        deadline: ConfinedDeadline,
    ) {
        withLivePin(
            notReadyMessage = "Confined helper was stopped",
            stoppedMessage = "Confined helper stopped during Live handoff",
        ) {
            ConfinedHelperChannel(native, target, { Thread.currentThread().isInterrupted || stopping.get() || cancelled() }, context.daemonProcess::isAlive).send(bytes, deadline)
        }
    }

    private fun withLivePin(
        notReadyMessage: String,
        stoppedMessage: String,
        action: () -> Unit,
    ) {
        synchronized(stateLock) {
            check(state is State.Ready && !stopping.get()) { notReadyMessage }
            activeLiveOps++
        }
        try {
            action()
            synchronized(stateLock) {
                check(state is State.Ready && !stopping.get()) { stoppedMessage }
            }
        } finally {
            synchronized(stateLock) {
                activeLiveOps--
                if (activeLiveOps == 0) drainLatch?.countDown()
            }
        }
    }

    fun requireReady(
        binding: ConfinedBinding,
        deadline: ConfinedDeadline,
    ) {
        acquire(deadline)
        try {
            val current = state
            check(current is State.Ready && !stopping.get() && binding == plan.manifest.binding) {
                "Confined helper is not Ready for this generation"
            }
            val _ = dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = {
                    plan.validateDescriptors()
                    authenticate(current.connection.socket)
                    val connected = current.connection.channel
                    check(connected.pollFrame(deadline) == null) { "Unsolicited confined helper response after Ready" }
                    connected.checkDeadline(deadline)
                },
                rollback = {
                    synchronized(stateLock) { state = State.Stopped }
                    closeSocket(current.connection.socket)
                },
            )
        } finally {
            lock.unlock()
        }
    }

    fun prepare(deadline: ConfinedDeadline): ConfinedHelperPreparation {
        val acquireFailure = acquireForPrepare(deadline)
        if (acquireFailure != null) return acquireFailure
        return try {
            executePreparation(deadline)
        } finally {
            lock.unlock()
        }
    }

    private fun acquireForPrepare(deadline: ConfinedDeadline): ConfinedHelperPreparation.Rejected? =
        try {
            acquire(deadline)
            null
        } catch (interrupted: InterruptedException) {
            stopping.set(true)
            Thread.currentThread().interrupt()
            rejectPreparation(interrupted)
        } catch (failure: TimeoutException) {
            stopping.set(true)
            rejectPreparation(failure)
        } catch (failure: ConfinedHelperRejection) {
            stopping.set(true)
            rejectPreparation(failure)
        } catch (failure: IllegalArgumentException) {
            stopping.set(true)
            rejectPreparation(failure)
        } catch (failure: IllegalStateException) {
            stopping.set(true)
            rejectPreparation(failure)
        } catch (failure: MazewallException) {
            stopping.set(true)
            rejectPreparation(failure)
        }

    // SUPPRESSION-RATIONALE: [host-boundary] Classify non-fatal preparation/rollback Exceptions as Rejected while letting fatal Errors escape.
    @Suppress("TooGenericExceptionCaught")
    private fun executePreparation(deadline: ConfinedDeadline): ConfinedHelperPreparation {
        synchronized(stateLock) {
            check(state is State.Unprepared) { "Confined parent setup is already spent" }
            state = State.Preparing
        }
        var openSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        var activeTransfer: SupervisorOwnedFd? = null
        return try {
            dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = {
                    val connection = runPreparationHandshake(
                        deadline = deadline,
                        onSocket = { openSocket = it },
                        onTransfer = { activeTransfer = it },
                    )
                    synchronized(stateLock) { state = State.Ready(connection) }
                    ConfinedHelperPreparation.Ready(plan.manifest.binding, this)
                },
                rollback = {
                    synchronized(stateLock) { state = State.Stopped }
                    val cleanup = ResourceRetirement()
                    cleanup.attempt {
                        activeTransfer?.retire()
                        activeTransfer = null
                    }
                    cleanup.attempt {
                        openSocket?.let(::closeSocket)
                        openSocket = null
                    }
                    cleanup.finish()
                },
            )
        } catch (failure: Exception) {
            rejectPreparation(failure)
        }
    }

    private fun rejectPreparation(failure: Exception): ConfinedHelperPreparation.Rejected {
        val rejection = ConfinedHelperRejection.classify(failure, ConfinedRejectReason.RuntimeClosure)
        return ConfinedHelperPreparation.Rejected(rejection.reason, rejection)
    }

    private fun runPreparationHandshake(
        deadline: ConfinedDeadline,
        onSocket: (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit,
        onTransfer: (SupervisorOwnedFd?) -> Unit,
    ): ActiveConnection {
        plan.validate()
        val connection = connect(deadline, cleanup = false, onSocket = onSocket)
        val connected = connection.channel
        val binding = plan.manifest.binding
        connected.sendFrame(ConfinedHelperProtocol.Frame.Setup(plan.manifest, deadline))
        expect(connected, ConfinedHelperProtocol.Frame.Control(ConfinedHelperProtocol.ControlTag.SetupAccepted, binding, deadline), deadline)
        for (index in plan.manifest.capabilities.indices) {
            connected.checkDeadline(deadline)
            val transfer = plan.duplicateForTransfer(index)
            onTransfer(transfer)
            connected.sendFrame(ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Offer, binding, index, deadline))
            expect(connected, ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Expected, binding, index, deadline), deadline)
            connected.sendDescriptor(transfer, deadline)
            expect(connected, ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Received, binding, index, deadline), deadline)
            transfer.retire()
            onTransfer(null)
        }
        connected.sendFrame(ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Complete, binding, plan.manifest.capabilities.size, deadline))
        expect(connected, ConfinedHelperProtocol.Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, binding, deadline), deadline)
        plan.validateDescriptors()
        connected.checkDeadline(deadline)
        return connection
    }

    fun retire(deadline: ConfinedDeadline) {
        stopping.set(true)
        acquire(deadline)
        try {
            val current = state
            if (current is State.Retired) return
            var activeSocket = (current as? State.Ready)?.connection?.socket
            val readyChannel = (current as? State.Ready)?.connection?.channel
            var recordedReceipt = (current as? State.ReceiptRecorded)?.receipt
            synchronized(stateLock) { state = State.Stopped }
            dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = {
                    awaitLiveOperationsDrained(deadline)
                    if (recordedReceipt == null) {
                        val connection = acquireRetireConnection(activeSocket, readyChannel, deadline) { activeSocket = it }
                        val receipt = requestRetirement(connection, deadline)
                        recordedReceipt = receipt
                        synchronized(stateLock) { state = State.ReceiptRecorded(receipt) }
                    }
                    activeSocket?.let(::closeSocket)
                    activeSocket = null
                    synchronized(stateLock) { state = State.Retired(recordedReceipt) }
                },
                rollback = {
                    activeSocket?.let(::closeSocket)
                    activeSocket = null
                },
            )
        } finally {
            lock.unlock()
        }
    }

    private fun acquireRetireConnection(
        existingSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
        existingChannel: ConfinedHelperChannel?,
        deadline: ConfinedDeadline,
        onSocket: (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit,
    ): ActiveConnection =
        if (existingSocket != null && existingChannel != null) {
            ActiveConnection(existingSocket, existingChannel)
        } else {
            existingSocket?.let(::closeSocket)
            connect(deadline, cleanup = true, onSocket = onSocket)
        }

    private fun requestRetirement(
        connection: ActiveConnection,
        deadline: ConfinedDeadline,
    ): ConfinedHelperProtocol.Frame.Retired {
        authenticate(connection.socket)
        val binding = plan.manifest.binding
        connection.channel.sendFrame(ConfinedHelperProtocol.Frame.Control(ConfinedHelperProtocol.ControlTag.Retire, binding, deadline))
        val received = connection.channel.receiveFrame(deadline).frame
        val helper = requireNotNull(context.confinedHelper).identity
        check(
            received is ConfinedHelperProtocol.Frame.Retired &&
                received.binding == binding &&
                received.deadline == deadline &&
                received.helperPid == helper.pid &&
                received.helperStartTicks == helper.startTimeTicks,
        ) {
            "Confined retirement receipt differs from the acquired helper"
        }
        return received
    }

    private fun awaitLiveOperationsDrained(deadline: ConfinedDeadline) {
        val latch = synchronized(stateLock) {
            if (activeLiveOps == 0) return
            drainLatch ?: CountDownLatch(1).also { drainLatch = it }
        }
        val remaining = deadline.remainingNanos(ConfinedDeadline.now(native))
        if (remaining <= 0L || !latch.await(remaining, TimeUnit.NANOSECONDS)) {
            throw TimeoutException("Timed out waiting for active live helper operations")
        }
    }

    private fun acquire(deadline: ConfinedDeadline) {
        if (!lock.tryLock(deadline.remainingNanos(ConfinedDeadline.now(native)), TimeUnit.NANOSECONDS)) {
            throw TimeoutException("Confined parent I/O is still active")
        }
    }

    private fun connect(
        deadline: ConfinedDeadline,
        cleanup: Boolean,
        onSocket: (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit,
    ): ActiveConnection {
        deadline.remainingNanos(ConfinedDeadline.now(native))
        val result = native.networking.socket(
            NativeConstants.AF_UNIX,
            NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC or NativeConstants.O_NONBLOCK.toInt(),
            0,
        )
        val _ = result.helperValue("acquire parent helper control socket")
        val acquired = result.getFdOrThrow("acquire parent helper control socket", FileDescriptorRole.UnixSocket)
        onSocket(acquired)
        val connected = ConfinedHelperChannel(
            native,
            acquired,
            {
                Thread.currentThread().isInterrupted || (!cleanup && state !is State.Stopped && (stopping.get() || cancelled()))
            },
            context.daemonProcess::isAlive,
        )
        connected.connect(context.socketPath, deadline)
        authenticate(acquired)
        connected.checkDeadline(deadline)
        connected.send(ConfinedWirePreludes.controlFrame(), deadline)
        return ActiveConnection(acquired, connected)
    }

    private fun authenticate(acquired: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        ConfinedHelperRejection.classifyObservation {
            val bootstrap = requireNotNull(context.confinedBootstrap)
            requireNotNull(context.confinedHelper)
            bootstrap.requireCommon()
            observations.requirePeer(SupervisorHelperCredentials.observe(native, acquired), bootstrap.child)
            context.daemonPidfd?.let { pidfd ->
                check(ParentPidfd.isParentAlive(native, pidfd)) { "Confined daemon pidfd indicates daemon exited" }
            }
            verifyDaemonAncestry(bootstrap)
            val lineage = HelperSecurityObservation.Lineage.entries.single { entry ->
                plan.manifest.ancestry.canonical
                    .endsWith("lineage=${entry.wire}\n")
            }
            val parent = observations.observeAncestry(plan.binding.ownerPid, native.process.gettid(), lineage)
            check(
                parent.identity == bootstrap.parent.identity &&
                    parent.identity.startTimeTicks == plan.binding.ownerStartTicks &&
                    parent.ancestry.canonical == plan.manifest.ancestry.canonical,
            ) { "Confined parent ancestry differs" }
            parent.requireLineage(bootstrap.parent, lineage)
        }
    }

    private fun verifyDaemonAncestry(bootstrap: SocketHelperProcess.ConfinedStartup) {
        val daemonPid = bootstrap.child.identity.pid
        if (state is State.Unprepared || state is State.Preparing) {
            val daemon = observations.observeAncestry(daemonPid, Tid(daemonPid.value), HelperSecurityObservation.Lineage.Bootstrap)
            check(daemon.identity == bootstrap.child.identity) { "Confined daemon incarnation changed" }
            check(daemon.ancestry.canonical == bootstrap.child.ancestry.canonical) {
                "Confined daemon lineage changed before setup completed"
            }
            daemon.requireLineage(bootstrap.child, HelperSecurityObservation.Lineage.Bootstrap)
            return
        }
        val daemon = observations.observeSealedAncestry(daemonPid, Tid(daemonPid.value), HelperSecurityObservation.Lineage.Bootstrap)
        check(daemon.identity == bootstrap.child.identity) { "Confined daemon incarnation changed" }
        if (daemon.matchesLineage(bootstrap.child, HelperSecurityObservation.Lineage.Bootstrap)) {
            daemon.requireLineage(bootstrap.child, HelperSecurityObservation.Lineage.Bootstrap)
        } else {
            daemon
                .withLineage(HelperSecurityObservation.Lineage.DaemonSealed)
                .requireLineage(bootstrap.child, HelperSecurityObservation.Lineage.DaemonSealed)
        }
    }

    private fun expect(
        channel: ConfinedHelperChannel,
        expected: ConfinedHelperProtocol.Frame,
        deadline: ConfinedDeadline,
    ) {
        val received = channel.receiveFrame(deadline).frame
        check(received.binding == expected.binding && received.deadline == expected.deadline) { "Confined parent response binding or deadline differs" }
        if (received is ConfinedHelperProtocol.Frame.Rejected) throw ConfinedHelperRejection(received.reason, received.errno)
        check(received == expected) { "Unexpected confined parent response" }
    }

    private fun closeSocket(target: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        SupervisorOwnedFd(target, native.fileSystem).retire()
    }
}
