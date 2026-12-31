package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.internal.execution.LiveObservationEndpoint
import dev.mazewall.enforcer.internal.execution.LiveReceiverRetirement
import dev.mazewall.enforcer.internal.execution.LiveValidationTransport
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Owns the Live validation socket without interpreting Legacy validation requests. */
internal class LiveInstallationLifetime(
    private val owner: Thread,
    private val native: NativeEngine,
    private val receipt: LiveValidationTransport?,
    private val onRetire: (LiveInstallationLifetime) -> Unit = {},
) : Retireable {
    constructor(owner: Thread, native: NativeEngine) : this(owner, native, null)

    private companion object {
        const val RETIRE_TIMEOUT_SECONDS = 5L
    }

    private sealed interface OwnerPhase {
        val watcherOrNull: Thread?
        val failureOrNull: Throwable?

        data class Active(
            override val watcherOrNull: Thread? = null,
        ) : OwnerPhase {
            override val failureOrNull: Throwable? = null
        }

        data class Stopped(
            override val failureOrNull: Throwable? = null,
            override val watcherOrNull: Thread? = null,
        ) : OwnerPhase
    }

    @Volatile private var phase: OwnerPhase = OwnerPhase.Active()
    private val completed = CountDownLatch(1)

    @Volatile private var reactor: Thread? = null

    internal fun hasReactorForTest(): Boolean = reactor != null

    internal fun isReactorAliveForTest(): Boolean = reactor?.isAlive == true

    internal fun awaitReactorExitForTest(timeoutMillis: Long): Boolean {
        val current = reactor ?: return true
        current.join(timeoutMillis)
        return !current.isAlive
    }

    @Volatile private var endpoint: LiveObservationEndpoint? = null

    @Synchronized
    fun healthFailure(): Throwable? = phase.failureOrNull

    @Synchronized
    fun requireReusable() {
        val current = phase
        if (current is OwnerPhase.Stopped) {
            throw IllegalStateException("Permanent Live supervisor installation failed or retired; use a new platform thread", current.failureOrNull)
        }
    }

    @Synchronized
    fun start() {
        val current = phase
        if (current.watcherOrNull != null) return
        val started = Thread({
            try {
                owner.join()
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } finally {
                retire()
            }
        }, "live-supervisor-owner-${owner.threadId()}").apply {
            isDaemon = true
            start()
        }
        phase = when (current) {
            is OwnerPhase.Active -> current.copy(watcherOrNull = started)
            is OwnerPhase.Stopped -> current.copy(watcherOrNull = started)
        }
    }

    fun attach(
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ready: CountDownLatch,
    ) {
        var receiver: ReceiverRetirement? = null
        var thread: Thread? = null
        ResourceRetirement.runWithFailureRollback(
            action = {
                receiver = ReceiverRetirement()
                receipt?.registerReceiver(receiver, socket)
                thread = Thread({ runReceiver(socket, ready) }, "live-validation-listener-${socket.value}").apply { isDaemon = true }
                reactor = thread
                thread.start()
                receiver.started(thread)
            },
            rollback = { _ ->
                val started = thread != null && thread.state != Thread.State.NEW
                if (!started) {
                    attempt { native.fileSystem.close(socket).getOrThrow("close failed Live listener startup") }
                }
                val retained = checkNotNull(failure)
                try {
                    fail(retained)
                } finally {
                    ready.countDown()
                    if (started) {
                        checkNotNull(receiver).started(thread)
                    } else {
                        completed.countDown()
                        receiver?.unstartedClosed()
                    }
                }
            },
        )
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Receiver thread-top captures every Throwable (incl. Error) to poison lifetime and release latches.
    private fun runReceiver(
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ready: CountDownLatch,
    ) {
        var problem: Throwable? = null
        try {
            val channel = ConfinedHelperChannel(native, socket, { false }, { true })
            val ackDeadline = ConfinedDeadline.mint(native) { TimeUnit.SECONDS.toNanos(5) }
            val ack = channel.receive(1, ackDeadline).single().toInt() and 0xff
            check(SupervisorValidationDecoder.handshake(ack) == SupervisorValidationDecodeResult.HandshakeAccepted) { "Invalid Live listener acknowledgement" }
            val installed = receipt?.install(socket)
            endpoint = installed
            if (phase is OwnerPhase.Stopped) installed?.revoke()
            ready.countDown()
            var sequence = 0L
            while (phase is OwnerPhase.Active) {
                val idleCap = ConfinedDeadline.mint(native) { TimeUnit.SECONDS.toNanos(1) }
                if (!channel.pollObservationInput(idleCap)) continue
                // mint clamps this once to the existing maximum; the offered deadline can only shorten it.
                val cap = ConfinedDeadline.mint(native) { Long.MAX_VALUE }
                val prefix = channel.receive(LiveObservationProtocol.PREFIX_BYTES, cap)
                val deadline = cap.accept(LiveObservationProtocol.deadline(prefix), ConfinedDeadline.now(native))
                val request = prefix + channel.receive(LiveObservationProtocol.REQUEST_BYTES - prefix.size, deadline)
                val parsed = LiveObservationProtocol.parseRequest(request, sequence)
                sequence = parsed.sequence
                when (parsed.kind) {
                    LiveObservationKind.Observe -> {
                        val matched = endpoint?.observe(parsed.tid) ?: false
                        channel.send(LiveObservationProtocol.response(request, matched), deadline)
                    }
                    LiveObservationKind.Authorize -> {
                        val verdict = endpoint?.authorize(parsed) ?: LiveAuthorizationVerdict.Deny
                        channel.send(LiveObservationProtocol.authorizationResponse(request, verdict), deadline)
                    }
                }
            }
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            problem = interrupted
        } catch (caught: Error) {
            problem = caught
            throw caught
        } catch (caught: Exception) {
            problem = caught
        } finally {
            val cleanup = ResourceRetirement()
            problem?.let(cleanup::record)
            cleanup.attempt { endpoint?.revoke() }
            cleanup.attempt { native.fileSystem.close(socket).getOrThrow("close Live validation socket") }
            cleanup.finishFailure()?.let(::fail)
            ready.countDown()
            completed.countDown()
        }
    }

    private fun requireNotReceiverThread() {
        check(Thread.currentThread() !== reactor) { "Live listener cannot await its own retirement" }
    }

    private inner class ReceiverRetirement : LiveReceiverRetirement {
        private val resolved = CountDownLatch(1)

        @Volatile private var started: Thread? = null

        fun started(thread: Thread) {
            started = thread
            resolved.countDown()
        }

        fun unstartedClosed() = resolved.countDown()

        override fun physicallyExited(): Boolean = resolved.count == 0L && started?.isAlive != true

        override fun failure(): Throwable? = synchronized(this@LiveInstallationLifetime) { phase.failureOrNull }

        override fun awaitPhysicalExit() {
            requireNotReceiverThread()
            var interrupted = false
            try {
                while (true) {
                    try {
                        resolved.await()
                        break
                    } catch (_: InterruptedException) {
                        interrupted = true
                    }
                }
                val thread = started ?: return
                check(Thread.currentThread() !== thread) { "Live listener cannot await its own retirement" }
                while (thread.isAlive) {
                    try {
                        thread.join()
                    } catch (_: InterruptedException) {
                        interrupted = true
                    }
                }
            } finally {
                if (interrupted) Thread.currentThread().interrupt()
            }
        }
    }

    fun fail(cause: Throwable) {
        synchronized(this) {
            val current = phase
            phase = OwnerPhase.Stopped(current.failureOrNull, current.watcherOrNull)
        }
        val cleanup = ResourceRetirement()
        cleanup.attempt { endpoint?.revoke() }
        val revokeFailure = cleanup.finishFailure()
        val retained = if (revokeFailure == null) cause else CleanupFailures.merge(cause, revokeFailure)
        synchronized(this) {
            val current = phase
            phase = OwnerPhase.Stopped(CleanupFailures.merge(current.failureOrNull, retained), current.watcherOrNull)
        }
    }

    fun closeAndAwait() {
        retire()
        check(Thread.currentThread() !== reactor) { "Live listener cannot await its own retirement" }
        awaitCleanupDeadline(TimeUnit.SECONDS.toNanos(RETIRE_TIMEOUT_SECONDS)) { completed.await(it, TimeUnit.NANOSECONDS) }
        synchronized(this) { phase.failureOrNull }?.let { throw it }
    }

    override fun retire() {
        val currentWatcher = synchronized(this) {
            val current = phase
            phase = OwnerPhase.Stopped(current.failureOrNull, current.watcherOrNull)
            current.watcherOrNull
        }
        try {
            endpoint?.revoke()
        } finally {
            onRetire(this)
            currentWatcher?.interrupt()
        }
    }
}
