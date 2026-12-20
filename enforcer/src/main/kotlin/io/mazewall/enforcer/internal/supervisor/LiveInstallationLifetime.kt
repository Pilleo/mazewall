package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.internal.execution.LiveObservationEndpoint
import io.mazewall.enforcer.internal.execution.LiveReceiverRetirement
import io.mazewall.enforcer.internal.execution.LiveValidationTransport
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Owns the Live validation socket without interpreting Legacy validation requests. */
internal class LiveInstallationLifetime(
    private val owner: Thread,
    private val native: NativeEngine,
    private val receipt: LiveValidationTransport?,
) : AutoCloseable {
    constructor(owner: Thread, native: NativeEngine) : this(owner, native, null)

    private companion object {
        const val RETIRE_TIMEOUT_SECONDS = 5L
    }

    private val stopped = AtomicBoolean(false)
    private val completed = CountDownLatch(1)
    private var failure: Throwable? = null
    private var watcher: Thread? = null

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
    fun healthFailure(): Throwable? = failure

    @Synchronized
    fun requireReusable() {
        val cause = failure
        if (stopped.get() || cause != null) {
            throw IllegalStateException("Permanent Live supervisor installation failed or retired; use a new platform thread", cause)
        }
    }

    @Synchronized
    fun start() {
        watcher = Thread({
            try {
                owner.join()
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } finally {
                close()
            }
        }, "live-supervisor-owner-${owner.threadId()}").apply {
            isDaemon = true
            start()
        }
    }

    @Suppress("TooGenericExceptionCaught") // One socket rollback preserves every failure and interrupted status.
    fun attach(
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ready: CountDownLatch,
    ) {
        var receiver: ReceiverRetirement? = null
        var thread: Thread? = null
        try {
            receiver = ReceiverRetirement()
            receipt?.registerReceiver(receiver, socket)
            thread = Thread({ runReceiver(socket, ready) }, "live-validation-listener-${socket.value}").apply { isDaemon = true }
            reactor = thread
            thread.start()
            receiver.started(thread)
        } catch (problem: Throwable) {
            rollbackFailedAttach(problem, socket, ready, receiver, thread)
        }
    }

    @Suppress("InstanceOfCheckForException") // Preserves InterruptedException flag after rollback cleanup.
    private fun rollbackFailedAttach(
        problem: Throwable,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ready: CountDownLatch,
        receiver: ReceiverRetirement?,
        thread: Thread?,
    ): Nothing {
        val started = thread != null && thread.state != Thread.State.NEW
        val retained = if (started) problem else closeUnstartedSocket(socket, problem)
        if (problem is InterruptedException) Thread.currentThread().interrupt()
        try {
            fail(retained)
        } finally {
            ready.countDown()
            if (started) {
                checkNotNull(receiver).started(checkNotNull(thread))
            } else {
                completed.countDown()
                receiver?.unstartedClosed()
            }
        }
        throw retained
    }

    @Suppress("TooGenericExceptionCaught", "InstanceOfCheckForException") // Rollback preserves primary attach error and interruption on close failure.
    private fun closeUnstartedSocket(
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        retained: Throwable,
    ): Throwable =
        try {
            native.fileSystem.close(socket).getOrThrow("close failed Live listener startup")
            retained
        } catch (cleanup: Throwable) {
            if (cleanup is InterruptedException) Thread.currentThread().interrupt()
            CleanupFailures.merge(retained, cleanup)
        }

    @Suppress("TooGenericExceptionCaught") // The receiver retains all failures before publishing completion.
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
            if (stopped.get()) installed?.revoke()
            ready.countDown()
            var sequence = 0L
            while (!stopped.get()) {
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
                    LiveObservationProtocol.REQUEST_OBSERVE -> {
                        val matched = endpoint?.observe(parsed.tid) ?: false
                        channel.send(LiveObservationProtocol.response(request, matched), deadline)
                    }
                    LiveObservationProtocol.REQUEST_AUTHORIZE -> {
                        val verdict = endpoint?.authorize(parsed) ?: LiveAuthorizationVerdict.Deny
                        channel.send(LiveObservationProtocol.authorizationResponse(request, verdict), deadline)
                    }
                    else -> throw IllegalArgumentException("Unsupported Live observation kind")
                }
            }
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            problem = interrupted
        } catch (caught: Throwable) {
            problem = caught
        } finally {
            try {
                endpoint?.revoke()
            } catch (cleanup: Throwable) {
                problem = CleanupFailures.merge(problem, cleanup)
            }
            try {
                native.fileSystem.close(socket).getOrThrow("close Live validation socket")
            } catch (cleanup: Throwable) {
                problem = CleanupFailures.merge(problem, cleanup)
            }
            problem?.let(::fail)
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

        override fun failure(): Throwable? = synchronized(this@LiveInstallationLifetime) { failure }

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

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Folds endpoint revocation failures into the lifetime failure without losing primary causes.
    @Suppress("TooGenericExceptionCaught")
    fun fail(cause: Throwable) {
        stopped.set(true)
        val cleanup =
            try {
                endpoint?.revoke()
                null
            } catch (thrown: Throwable) {
                thrown
            }
        if (cleanup is InterruptedException) Thread.currentThread().interrupt()
        val retained = if (cleanup == null) cause else CleanupFailures.merge(cause, cleanup)
        synchronized(this) { failure = CleanupFailures.merge(failure, retained) }
    }

    fun closeAndAwait() {
        close()
        check(Thread.currentThread() !== reactor) { "Live listener cannot await its own retirement" }
        SocketCleanup.await(TimeUnit.SECONDS.toNanos(RETIRE_TIMEOUT_SECONDS)) { completed.await(it, TimeUnit.NANOSECONDS) }
        synchronized(this) { failure }?.let { throw it }
    }

    override fun close() {
        stopped.set(true)
        try {
            endpoint?.revoke()
        } finally {
            synchronized(this) { watcher }?.interrupt()
        }
    }
}
