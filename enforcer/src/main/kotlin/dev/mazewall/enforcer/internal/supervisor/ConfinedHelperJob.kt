package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.ResourceRetirement
import java.io.IOException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

private const val EPERM = 1
private const val EACCES = 13
private const val MAX_RELAY_QUEUED_READS = 2
private const val MAX_DIRECT_QUEUED_READS = 256

internal enum class ConfinedDelivery { Direct, Relay }

internal class ConfinedHelperRejection(
    val reason: ConfinedRejectReason,
    val errno: Int?,
    cause: Throwable? = null,
) : IOException("Confined helper rejected: $reason errno=${errno ?: "none"}", cause) {
    companion object {
        fun nativeFailure(
            operation: String,
            errno: Int,
        ): ConfinedHelperRejection = ConfinedHelperRejection(nativeReason(errno), errno, IOException("$operation failed with errno=$errno"))

        fun classify(
            cause: Throwable,
            fallback: ConfinedRejectReason,
        ): ConfinedHelperRejection =
            when (cause) {
            is ConfinedHelperRejection -> cause
            is SupervisorCloseFailure -> ConfinedHelperRejection(nativeReason(cause.errno), cause.errno, cause)
            is java.nio.file.AccessDeniedException -> ConfinedHelperRejection(ConfinedRejectReason.Permission, EACCES, cause)
            is TimeoutException -> ConfinedHelperRejection(ConfinedRejectReason.Timeout, null, cause)
            else -> ConfinedHelperRejection(fallback, null, cause)
        }

        fun <T> classifyObservation(
            fallback: ConfinedRejectReason = ConfinedRejectReason.Ancestry,
            action: () -> T,
        ): T =
            try {
                action()
            } catch (failure: IOException) {
                rethrowClassified(failure, fallback)
            } catch (failure: IllegalArgumentException) {
                rethrowClassified(failure, fallback)
            } catch (failure: IllegalStateException) {
                rethrowClassified(failure, fallback)
            } catch (failure: MazewallException) {
                rethrowClassified(failure, fallback)
            } catch (failure: NoSuchElementException) {
                rethrowClassified(failure, fallback)
            } catch (failure: SecurityException) {
                rethrowClassified(failure, fallback)
            } catch (failure: ArithmeticException) {
                rethrowClassified(failure, fallback)
            } catch (failure: UnsupportedOperationException) {
                rethrowClassified(failure, fallback)
            } catch (failure: TimeoutException) {
                rethrowClassified(failure, fallback)
            }

        private fun rethrowClassified(
            failure: Exception,
            fallback: ConfinedRejectReason,
        ): Nothing = throw classify(failure, fallback)

        private fun nativeReason(errno: Int): ConfinedRejectReason = if (errno == EPERM || errno == EACCES) ConfinedRejectReason.Permission else ConfinedRejectReason.RuntimeClosure
    }
}

internal sealed interface ConfinedSetupResult {
    data class Ready(
        val binding: ConfinedBinding,
    ) : ConfinedSetupResult

    data class Rejected(
        val reason: ConfinedRejectReason,
        val errno: Int? = null,
        val cause: Throwable? = null,
    ) : ConfinedSetupResult
}

internal sealed interface ConfinedStage {
    data class SetupAccepted(
        val binding: ConfinedBinding,
    ) : ConfinedStage

    data class RootAdopted(
        val binding: ConfinedBinding,
        val index: Int,
    ) : ConfinedStage

    data class Quarantined(
        val binding: ConfinedBinding,
        val id: Long,
    ) : ConfinedStage

    data class Forwarded(
        val binding: ConfinedBinding,
        val id: Long,
    ) : ConfinedStage

    data class UpstreamAccepted(
        val binding: ConfinedBinding,
        val id: Long,
    ) : ConfinedStage

    data class IntermediateCommitted(
        val binding: ConfinedBinding,
        val id: Long,
    ) : ConfinedStage

    data class Done(
        val binding: ConfinedBinding,
        val id: Long,
    ) : ConfinedStage

    data class Denied(
        val binding: ConfinedBinding,
        val id: Long,
        val errno: Int,
    ) : ConfinedStage

    data class Failed(
        val cause: Throwable,
    ) : ConfinedStage
}

/** Heap-only staged lease; the existing pool worker is its sole helper I/O owner. */
internal class ConfinedHelperJob(
    val manifest: ConfinedManifest,
    val delivery: ConfinedDelivery,
    initialDeadline: ConfinedDeadline? = null,
) {
    sealed interface Command {
        data class BeginSetup(
            val manifest: ConfinedManifest,
            val deadline: ConfinedDeadline,
        ) : Command

        data class OfferRoot(
            val index: Int,
            val owner: SupervisorOwnedFd,
            val deadline: ConfinedDeadline,
        ) : Command

        data class FinishSetup(
            val count: Int,
            val deadline: ConfinedDeadline,
        ) : Command

        data class BeginRead(
            val request: ConfinedReadRequest,
            val deadline: ConfinedDeadline,
        ) : Command

        data class ResultForwarded(
            val id: Long,
            val deadline: ConfinedDeadline,
        ) : Command

        data class UpstreamReceived(
            val id: Long,
            val deadline: ConfinedDeadline,
        ) : Command

        data class IntermediateClosed(
            val id: Long,
            val deadline: ConfinedDeadline,
        ) : Command

        data class Cancel(
            val cause: Throwable,
        ) : Command
    }

    class Ticket internal constructor(
        val command: Command,
        val read: ConfinedReadExchange? = null,
    ) {
        val reply = read?.stage ?: CompletableFuture<ConfinedStage>()
    }

    private sealed interface ProtocolPhase {
        val state: ConfinedHelperState
        val setupDeadlineOrNull: ConfinedDeadline? get() = null

        data class Pending(
            override val state: ConfinedHelperState,
            override val setupDeadlineOrNull: ConfinedDeadline?,
        ) : ProtocolPhase

        data class Ready(
            override val state: ConfinedHelperState,
        ) : ProtocolPhase
    }

    private sealed interface DispatchSlot {
        val mailboxOrNull: Ticket? get() = null
        val currentOrNull: Ticket? get() = null

        data object Idle : DispatchSlot

        data class Queued(
            override val mailboxOrNull: Ticket,
        ) : DispatchSlot

        data class InFlight(
            override val currentOrNull: Ticket,
            override val mailboxOrNull: Ticket? = null,
        ) : DispatchSlot
    }

    private enum class RelayStep { Claimed, Forwarded, UpstreamAccepted, IntermediateCommitted }

    private class Claim(
        val id: Long,
        val handle: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
    ) {
        val quiesced = CountDownLatch(1)
    }

    private sealed interface ActiveReadPhase {
        val readOrNull: ConfinedReadExchange? get() = null
        val claimOrNull: Claim? get() = null

        data class Idle(
            override val claimOrNull: Claim? = null,
        ) : ActiveReadPhase

        data class InFlight(
            override val readOrNull: ConfinedReadExchange,
            override val claimOrNull: Claim? = null,
        ) : ActiveReadPhase

        data class Quarantined(
            override val readOrNull: ConfinedReadExchange,
            val owner: SupervisorOwnedFd,
        ) : ActiveReadPhase

        data class RelayClaimed(
            override val readOrNull: ConfinedReadExchange,
            override val claimOrNull: Claim,
            val step: RelayStep,
        ) : ActiveReadPhase
    }

    private sealed interface IoLifecycle {
        val terminalOrNull: Throwable? get() = null
        val isEnded: Boolean get() = false

        data object Running : IoLifecycle

        data class Cancelled(
            override val terminalOrNull: Throwable,
        ) : IoLifecycle

        data class Quiesced(
            override val terminalOrNull: Throwable,
        ) : IoLifecycle {
            override val isEnded: Boolean = true
        }
    }

    private val gate = Any()
    private var protocol: ProtocolPhase = ProtocolPhase.Pending(ConfinedHelperState.Unsealed, initialDeadline)
    private var dispatch: DispatchSlot = DispatchSlot.Idle
    private val maxQueuedReads: Int =
        when (delivery) {
            ConfinedDelivery.Relay -> MAX_RELAY_QUEUED_READS
            ConfinedDelivery.Direct -> MAX_DIRECT_QUEUED_READS
        }
    private val reads = ArrayDeque<Ticket>(2)
    private var readPhase: ActiveReadPhase = ActiveReadPhase.Idle()
    private var lastAdmitted = 0L
    private var lifecycle: IoLifecycle = IoLifecycle.Running
    private val ioQuiesced = CountDownLatch(1)

    val setup = CompletableFuture<ConfinedSetupResult>()

    /** OfferRoot consumes its owner even when admission refuses it. No native effect runs under gate. */
    fun submit(command: Command): CompletableFuture<ConfinedStage> {
        if (command is Command.BeginRead) return beginRead(command.request, command.deadline).stage
        if (command is Command.Cancel) {
            cancel(command.cause)
            return CompletableFuture.completedFuture(ConfinedStage.Failed(command.cause))
        }
        val ticket = Ticket(command)
        val rejected = synchronized(gate) { tryEnqueueMailbox(ticket) }
        if (rejected != null) {
            val cleanup = ResourceRetirement().apply { record(rejected) }
            if (command is Command.OfferRoot) cleanup.attempt(command.owner::retire)
            ticket.reply.complete(ConfinedStage.Failed(requireNotNull(cleanup.failure)))
        }
        return ticket.reply
    }

    private fun tryEnqueueMailbox(ticket: Ticket): Throwable? {
        lifecycle.terminalOrNull?.let { return it }
        if (lifecycle.isEnded) return RejectedExecutionException("Confined stage mailbox unavailable")
        return when (val currentDispatch = dispatch) {
            DispatchSlot.Idle -> {
                dispatch = DispatchSlot.Queued(ticket)
                null
            }
            is DispatchSlot.InFlight -> {
                if (currentDispatch.mailboxOrNull != null) {
                    RejectedExecutionException("Confined stage mailbox unavailable")
                } else {
                    dispatch = currentDispatch.copy(mailboxOrNull = ticket)
                    null
                }
            }
            is DispatchSlot.Queued -> RejectedExecutionException("Confined stage mailbox unavailable")
        }
    }

    fun beginRead(
        request: ConfinedReadRequest,
        deadline: ConfinedDeadline,
    ): ConfinedReadExchange = beginReadWithDelivery(request, deadline, delivery)

    fun beginDirectRead(
        binding: ConfinedBinding,
        purpose: HelperPurpose,
        index: Int,
        suffix: String,
        deadline: ConfinedDeadline,
        openFlags: Int = 0,
        openMode: Int = 0,
    ): ConfinedReadExchange {
        var allocated: ConfinedReadExchange? = null
        val rejected = synchronized(gate) {
            when {
                lifecycle.terminalOrNull != null -> lifecycle.terminalOrNull
                protocol.state !is ConfinedHelperState.Ready || binding != manifest.binding ->
                    IllegalStateException("Confined read has no matching ready generation or fresh identity")
                reads.size + (if (readPhase.readOrNull == null) 0 else 1) >= MAX_DIRECT_QUEUED_READS ->
                    RejectedExecutionException("Confined read queue is full")
                lastAdmitted == Long.MAX_VALUE ->
                    IllegalStateException("Confined read request IDs exhausted")
                else -> {
                    val id = ++lastAdmitted
                    val request = ConfinedReadRequest(binding, id, purpose, index, suffix, openFlags, openMode)
                    ConfinedReadExchange(request, deadline, ConfinedDelivery.Direct).also { exchange ->
                        allocated = exchange
                        reads.addLast(Ticket(Command.BeginRead(request, deadline), exchange))
                    }
                    null
                }
            }
        }
        return if (rejected != null) {
            ConfinedReadExchange(ConfinedReadRequest(binding, 1L, purpose, index, suffix, openFlags, openMode), deadline, ConfinedDelivery.Direct).also {
                fail(it, rejected)
            }
        } else {
            requireNotNull(allocated)
        }
    }

    private fun beginReadWithDelivery(
        request: ConfinedReadRequest,
        deadline: ConfinedDeadline,
        readDelivery: ConfinedDelivery,
    ): ConfinedReadExchange {
        val exchange = ConfinedReadExchange(request, deadline, readDelivery)
        val rejected = synchronized(gate) {
            lifecycle.terminalOrNull ?: when {
                protocol.state !is ConfinedHelperState.Ready || request.binding != manifest.binding || request.id <= lastAdmitted ->
                    IllegalStateException("Confined read has no matching ready generation or fresh identity")
                reads.size + (if (readPhase.readOrNull == null) 0 else 1) >= maxQueuedReads -> RejectedExecutionException("Confined read queue is full")
                else -> {
                    lastAdmitted = request.id
                    reads.addLast(Ticket(Command.BeginRead(request, deadline), exchange))
                    null
                }
            }
        }
        if (rejected != null) fail(exchange, rejected)
        return exchange
    }

    /** Invoked by the sole I/O loop, including idle steps while an earlier read awaits a relay. */
    fun poll(now: Long): Ticket? {
        tick(now)
        return synchronized(gate) {
            if (lifecycle.terminalOrNull != null || lifecycle.isEnded || dispatch.currentOrNull != null) return@synchronized null
            val queued = dispatch.mailboxOrNull
            val ticket = if (queued != null) {
                queued
            } else if (readPhase.readOrNull == null && readPhase.claimOrNull?.quiesced?.count != 1L) {
                reads.removeFirstOrNull()
            } else {
                null
            }
            if (ticket == null) return@synchronized null
            dispatch = DispatchSlot.InFlight(ticket)
            if (requireNotNull(ticket.command.deadline()).nanos <= now) throw TimeoutException("Confined command expired")
            admit(ticket)
            ticket
        }
    }

    /** Also called at transport poll boundaries; expires queued work without taking a stage. */
    fun tick(now: Long) {
        val expired = synchronized(gate) {
            reads.filter { requireNotNull(it.read).deadline.nanos <= now }.also { reads.removeAll(it.toSet()) }
        }
        expired.forEach { fail(requireNotNull(it.read), TimeoutException("Queued confined read expired")) }
        synchronized(gate) {
            if (lifecycle.terminalOrNull != null || lifecycle.isEnded) return
            val inFlight = dispatch.currentOrNull?.command?.deadline() ?: readPhase.readOrNull?.deadline ?: protocol.setupDeadlineOrNull
            if (inFlight != null && inFlight.nanos <= now) {
                lifecycle = IoLifecycle.Cancelled(TimeoutException("Confined operation expired"))
            }
        }
    }

    fun acknowledge(
        ticket: Ticket,
        stage: ConfinedStage,
    ) {
        synchronized(gate) {
            requireCurrent(ticket)
            val binding = manifest.binding
            when (val command = ticket.command) {
                is Command.BeginSetup -> {
                    check(stage == ConfinedStage.SetupAccepted(binding))
                    step(ConfinedHelperEvent.SetupValidated(binding, command.deadline))
                }
                is Command.OfferRoot -> {
                    check(stage == ConfinedStage.RootAdopted(binding, command.index))
                    check(!command.owner.handle.isLiveForIo()) { "Root receipt requires committed intermediate close" }
                    step(ConfinedHelperEvent.RootAdopted(binding, command.index, command.deadline))
                }
                is Command.ResultForwarded -> {
                    requireRead(command.id, command.deadline)
                    val claimed = readPhase as? ActiveReadPhase.RelayClaimed
                    check(stage == ConfinedStage.Forwarded(binding, command.id) && claimed?.step == RelayStep.Claimed)
                    readPhase = claimed.copy(step = RelayStep.Forwarded)
                }
                is Command.UpstreamReceived -> {
                    requireRead(command.id, command.deadline)
                    val claimed = readPhase as? ActiveReadPhase.RelayClaimed
                    check(stage == ConfinedStage.UpstreamAccepted(binding, command.id) && claimed?.step == RelayStep.Forwarded)
                    readPhase = claimed.copy(step = RelayStep.UpstreamAccepted)
                }
                is Command.IntermediateClosed -> {
                    requireRead(command.id, command.deadline)
                    val claimed = readPhase as? ActiveReadPhase.RelayClaimed
                    check(stage == ConfinedStage.IntermediateCommitted(binding, command.id) && claimed?.step == RelayStep.UpstreamAccepted)
                    check(!claimed.claimOrNull.handle.isLiveForIo()) { "Relay intermediate still live" }
                    readPhase = claimed.copy(step = RelayStep.IntermediateCommitted)
                }
                is Command.BeginRead, is Command.FinishSetup, is Command.Cancel -> error("Wrong confined completion kind")
            }
            clearCurrentDispatch()
        }
        ticket.reply.complete(stage)
    }

    fun ready(ticket: Ticket) {
        synchronized(gate) {
            requireCurrent(ticket)
            val command = ticket.command as? Command.FinishSetup ?: error("Not completing confined setup")
            step(ConfinedHelperEvent.Sealed(manifest.binding, command.deadline))
            protocol = ProtocolPhase.Ready(protocol.state)
            clearCurrentDispatch()
        }
        setup.complete(ConfinedSetupResult.Ready(manifest.binding))
    }

    /** Ownership transfers on entry; failed/late receipt is disposed by this I/O owner. */
    fun quarantine(
        ticket: Ticket,
        owner: SupervisorOwnedFd,
    ) {
        var adopted = false
        try {
            val read = synchronized(gate) {
                requireCurrent(ticket)
                val read = requireNotNull(ticket.read)
                requireRead(read.request.id, read.deadline)
                check(readPhase !is ActiveReadPhase.Quarantined)
                step(ConfinedHelperEvent.Opened(manifest.binding, read.request.id, read.deadline))
                step(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Result(ConfinedHelperProtocol.ResultTag.Expected, manifest.binding, read.request.id, read.deadline)))
                step(ConfinedHelperEvent.ResultSent(manifest.binding, read.request.id, read.deadline))
                readPhase = ActiveReadPhase.Quarantined(read, owner)
                adopted = true
                clearCurrentDispatch()
                read
            }
            read.stage.complete(ConfinedStage.Quarantined(manifest.binding, read.request.id))
        } finally {
            if (!adopted) owner.retire()
        }
    }

    fun commitResult(
        id: Long,
        deadline: ConfinedDeadline,
    ) = synchronized(gate) {
        val read = requireRead(id, deadline)
        when (read.delivery) {
            ConfinedDelivery.Direct -> check(readPhase is ActiveReadPhase.Quarantined) { "Check failed." }
            ConfinedDelivery.Relay -> check((readPhase as? ActiveReadPhase.RelayClaimed)?.step == RelayStep.IntermediateCommitted)
        }
        step(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Result(ConfinedHelperProtocol.ResultTag.Received, manifest.binding, id, deadline)))
    }

    fun done(
        id: Long,
        deadline: ConfinedDeadline,
    ) {
        val (read, owner) = synchronized(gate) {
            val read = requireRead(id, deadline)
            step(ConfinedHelperEvent.ReadCompleted(manifest.binding, id, deadline))
            val owner = (readPhase as? ActiveReadPhase.Quarantined)?.owner
            readPhase = ActiveReadPhase.Idle(readPhase.claimOrNull)
            read to owner
        }
        when (read.delivery) {
            ConfinedDelivery.Direct -> {
                val descriptor = requireNotNull(owner)
                if (!read.result.complete(SupervisorDescriptorResult.Opened(descriptor))) descriptor.retire()
            }
            ConfinedDelivery.Relay -> check(owner == null)
        }
        read.completed.complete(ConfinedStage.Done(manifest.binding, id))
    }

    fun denied(
        ticket: Ticket,
        errno: Int,
    ) {
        val read = synchronized(gate) {
            requireCurrent(ticket)
            val read = requireNotNull(ticket.read)
            step(ConfinedHelperEvent.Denied(manifest.binding, read.request.id, errno, read.deadline))
            readPhase = ActiveReadPhase.Idle(readPhase.claimOrNull)
            clearCurrentDispatch()
            read
        }
        val denial = ConfinedStage.Denied(manifest.binding, read.request.id, errno)
        read.stage.complete(denial)
        read.completed.complete(denial)
        if (read.delivery == ConfinedDelivery.Direct) read.result.complete(SupervisorDescriptorResult.Denied(errno))
    }

    fun cancel(cause: Throwable) =
        synchronized(gate) {
            val existing = lifecycle.terminalOrNull
            if (existing == null || cause is Error) {
                val merged = CleanupFailures.merge(existing, cause)
                lifecycle = if (lifecycle.isEnded) IoLifecycle.Quiesced(merged) else IoLifecycle.Cancelled(merged)
            }
        }

    /** Called only after the actual helper I/O loop stops, never by a concurrent canceller. */
    fun quiesce() {
        val disposition = synchronized(gate) {
            if (lifecycle.isEnded) return
            val cause = lifecycle.terminalOrNull ?: IllegalStateException("Confined I/O loop ended")
            lifecycle = IoLifecycle.Quiesced(cause)
            val tickets = listOfNotNull(dispatch.currentOrNull, dispatch.mailboxOrNull) + reads
            dispatch = DispatchSlot.Idle
            reads.clear()
            val read = readPhase.readOrNull
            val owner = (readPhase as? ActiveReadPhase.Quarantined)?.owner
            readPhase = ActiveReadPhase.Idle(readPhase.claimOrNull)
            Disposition(tickets, read, owner, cause)
        }
        val (tickets, read, owner) = disposition
        val cause = disposition.cause
        val cleanup = ResourceRetirement().apply { record(cause) }
        try {
            tickets.forEach { ticket -> (ticket.command as? Command.OfferRoot)?.owner?.let { cleanup.attempt(it::retire) } }
            owner?.let { cleanup.attempt(it::retire) }
            val failure = requireNotNull(cleanup.failure)
            tickets.forEach { ticket ->
                ticket.reply.complete(ConfinedStage.Failed(failure))
                ticket.read?.let { fail(it, failure) }
            }
            read?.let { fail(it, failure) }
            val rejection = ConfinedHelperRejection.classify(cause, ConfinedRejectReason.Stopped)
            setup.complete(ConfinedSetupResult.Rejected(rejection.reason, rejection.errno, failure))
        } finally {
            ioQuiesced.countDown()
        }
        cleanup.failure?.let { if (it is Error) throw it }
    }

    fun claimQuarantined(id: Long): SupervisorOwnedFd? =
        synchronized(gate) {
            val quarantined = readPhase as? ActiveReadPhase.Quarantined ?: return@synchronized null
            val currentRead = quarantined.readOrNull
            if (currentRead.delivery != ConfinedDelivery.Relay || lifecycle.terminalOrNull != null || currentRead.request.id != id) {
                return@synchronized null
            }
            val owner = quarantined.owner
            readPhase = ActiveReadPhase.RelayClaimed(currentRead, Claim(id, owner.handle), RelayStep.Claimed)
            owner
        }

    /** The claimant calls this only after its native send loop and local disposition end. */
    fun releaseClaim(
        id: Long,
        failure: Throwable? = null,
    ) {
        val owner = synchronized(gate) {
            val owner = requireNotNull(readPhase.claimOrNull)
            check(owner.id == id && !owner.handle.isLiveForIo()) { "Claimed intermediate has not been disposed" }
            if (failure != null && lifecycle.terminalOrNull == null) {
                lifecycle = if (lifecycle.isEnded) IoLifecycle.Quiesced(failure) else IoLifecycle.Cancelled(failure)
            }
            owner
        }
        owner.quiesced.countDown()
    }

    fun awaitQuiescence(remainingNanos: () -> Long) {
        if (ioQuiesced.count != 0L) awaitCleanupDeadline(remainingNanos()) { ioQuiesced.await(it, TimeUnit.NANOSECONDS) }
        val owner = synchronized(gate) { readPhase.claimOrNull }
        if (owner != null && owner.quiesced.count != 0L) awaitCleanupDeadline(remainingNanos()) { owner.quiesced.await(it, TimeUnit.NANOSECONDS) }
    }

    val cancelled: Boolean get() = synchronized(gate) { lifecycle.terminalOrNull != null }

    val operationDeadline: ConfinedDeadline?
        get() = synchronized(gate) { dispatch.currentOrNull?.command?.deadline() ?: readPhase.readOrNull?.deadline ?: protocol.setupDeadlineOrNull }

    fun checkActive(now: Long) {
        tick(now)
        synchronized(gate) { lifecycle.terminalOrNull?.let { throw it } }
    }

    private fun clearCurrentDispatch() {
        val queued = dispatch.mailboxOrNull
        dispatch = if (queued != null) DispatchSlot.Queued(queued) else DispatchSlot.Idle
    }

    private data class Disposition(
        val tickets: List<Ticket>,
        val read: ConfinedReadExchange?,
        val owner: SupervisorOwnedFd?,
        val cause: Throwable,
    )

    private fun admit(ticket: Ticket) {
        val binding = manifest.binding
        when (val command = ticket.command) {
            is Command.BeginSetup -> {
                check(command.manifest.binding == binding)
                val existing = protocol.setupDeadlineOrNull
                check(existing == null || existing == command.deadline) { "Confined setup deadline changed after reservation" }
                step(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Setup(command.manifest, command.deadline)))
                protocol = ProtocolPhase.Pending(protocol.state, command.deadline)
            }
            is Command.OfferRoot -> step(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Offer, binding, command.index, command.deadline)))
            is Command.FinishSetup -> step(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Complete, binding, command.count, command.deadline)))
            is Command.BeginRead -> {
                step(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Read(command.request, command.deadline)))
                readPhase = ActiveReadPhase.InFlight(requireNotNull(ticket.read), readPhase.claimOrNull)
            }
            is Command.ResultForwarded -> {
                val activeRead = requireRead(command.id, command.deadline)
                check(activeRead.delivery == ConfinedDelivery.Relay && (readPhase as? ActiveReadPhase.RelayClaimed)?.step == RelayStep.Claimed)
            }
            is Command.UpstreamReceived -> {
                val activeRead = requireRead(command.id, command.deadline)
                check(activeRead.delivery == ConfinedDelivery.Relay && (readPhase as? ActiveReadPhase.RelayClaimed)?.step == RelayStep.Forwarded)
            }
            is Command.IntermediateClosed -> {
                val activeRead = requireRead(command.id, command.deadline)
                val claimed = readPhase as? ActiveReadPhase.RelayClaimed
                check(activeRead.delivery == ConfinedDelivery.Relay && claimed?.step == RelayStep.UpstreamAccepted && !claimed.claimOrNull.handle.isLiveForIo())
            }
            is Command.Cancel -> error("Cancellation is terminal admission, not queued I/O")
        }
    }

    private fun step(event: ConfinedHelperEvent) {
        val next = ConfinedHelperMachine.evaluate(protocol.state, event)
        if (next.state is ConfinedHelperState.Terminal) throw requireNotNull(next.state.cause)
        protocol = when (val current = protocol) {
            is ProtocolPhase.Pending -> current.copy(state = next.state)
            is ProtocolPhase.Ready -> current.copy(state = next.state)
        }
    }

    private fun requireCurrent(ticket: Ticket) {
        lifecycle.terminalOrNull?.let { throw it }
        check(!lifecycle.isEnded && dispatch.currentOrNull === ticket) { "Wrong confined stage owner" }
    }

    @IgnorableReturnValue
    private fun requireRead(
        id: Long,
        deadline: ConfinedDeadline,
    ): ConfinedReadExchange {
        lifecycle.terminalOrNull?.let { throw it }
        return requireNotNull(readPhase.readOrNull).also { check(it.request.id == id && it.deadline == deadline) { "Confined read identity or deadline mismatch" } }
    }

    private fun fail(
        read: ConfinedReadExchange,
        failure: Throwable,
    ) {
        read.stage.complete(ConfinedStage.Failed(failure))
        read.completed.complete(ConfinedStage.Failed(failure))
        if (read.delivery == ConfinedDelivery.Direct) read.result.completeExceptionally(failure)
    }

    private fun Command.deadline(): ConfinedDeadline? =
        when (this) {
        is Command.BeginSetup -> deadline
        is Command.OfferRoot -> deadline
        is Command.FinishSetup -> deadline
        is Command.BeginRead -> deadline
        is Command.ResultForwarded -> deadline
        is Command.UpstreamReceived -> deadline
        is Command.IntermediateClosed -> deadline
        is Command.Cancel -> null
    }
}

internal class ConfinedReadExchange internal constructor(
    val request: ConfinedReadRequest,
    val deadline: ConfinedDeadline,
    val delivery: ConfinedDelivery = ConfinedDelivery.Direct,
) {
    val stage = CompletableFuture<ConfinedStage>()
    val completed = CompletableFuture<ConfinedStage>()
    val result = CompletableFuture<SupervisorDescriptorResult>()
}
