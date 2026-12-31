package dev.mazewall.portal.internal
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeSyscallException
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeCloseFailure
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.NonblockingUnixStream
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.subprocess.PollerRegistration
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import java.io.IOException
import java.net.UnixDomainSocketAddress
import java.nio.channels.SocketChannel
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

private sealed interface HandoffState {
    val producerDone: Boolean

    data class AwaitingPublish(
        override val producerDone: Boolean = false,
    ) : HandoffState

    data class Ready(
        val descriptor: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        override val producerDone: Boolean = false,
    ) : HandoffState

    data class Claimed(
        override val producerDone: Boolean = false,
    ) : HandoffState

    data class CancelledAwaiting(
        override val producerDone: Boolean = false,
    ) : HandoffState

    data class CancelledHolding(
        val descriptor: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        val retiring: Boolean = false,
        override val producerDone: Boolean = false,
    ) : HandoffState

    data class CancelledSettled(
        override val producerDone: Boolean = false,
    ) : HandoffState
}

/** Owns an accepted descriptor until exactly one caller claims it or cancellation retires it. */
internal class AcceptedSocketHandoff(
    private val retire: (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit,
) {
    private var state: HandoffState = HandoffState.AwaitingPublish()

    fun publish(accepted: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        val cancel = synchronized(this) {
            when (val current = state) {
                is HandoffState.AwaitingPublish -> {
                    state = HandoffState.Ready(accepted, current.producerDone)
                    false
                }
                is HandoffState.CancelledAwaiting -> {
                    state = HandoffState.CancelledHolding(accepted, retiring = false, producerDone = current.producerDone)
                    true
                }
                is HandoffState.Ready,
                is HandoffState.Claimed,
                is HandoffState.CancelledHolding,
                is HandoffState.CancelledSettled,
                -> error("accepted descriptor already published")
            }
        }
        if (cancel) retirePending()
    }

    fun claim(): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? =
        synchronized(this) {
            val current = state as? HandoffState.Ready ?: return null
            state = HandoffState.Claimed(current.producerDone)
            current.descriptor
        }

    @IgnorableReturnValue
    fun cancel(): Boolean {
        synchronized(this) {
            when (val current = state) {
                is HandoffState.Claimed -> return true
                is HandoffState.AwaitingPublish -> state = HandoffState.CancelledAwaiting(current.producerDone)
                is HandoffState.Ready -> state = HandoffState.CancelledHolding(current.descriptor, retiring = false, producerDone = current.producerDone)
                is HandoffState.CancelledAwaiting, is HandoffState.CancelledHolding, is HandoffState.CancelledSettled -> Unit
            }
        }
        return retirePending()
    }

    fun completeProducer() {
        synchronized(this) {
            state = when (val current = state) {
                is HandoffState.AwaitingPublish -> current.copy(producerDone = true)
                is HandoffState.Ready -> current.copy(producerDone = true)
                is HandoffState.Claimed -> current.copy(producerDone = true)
                is HandoffState.CancelledAwaiting -> current.copy(producerDone = true)
                is HandoffState.CancelledHolding -> current.copy(producerDone = true)
                is HandoffState.CancelledSettled -> current.copy(producerDone = true)
            }
        }
    }

    val fullyRetired: Boolean
        get() = synchronized(this) {
            when (val current = state) {
                is HandoffState.Claimed -> true
                is HandoffState.CancelledAwaiting, is HandoffState.CancelledSettled -> current.producerDone
                is HandoffState.AwaitingPublish, is HandoffState.Ready, is HandoffState.CancelledHolding -> false
            }
        }

    private sealed interface PendingRetirement {
        data object None : PendingRetirement

        data object AlreadyRetiring : PendingRetirement

        data class Owned(
            val descriptor: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ) : PendingRetirement
    }

    private fun claimPendingRetirement(): PendingRetirement =
        synchronized(this) {
            when (val current = state) {
                is HandoffState.CancelledHolding -> {
                    if (current.retiring) {
                        PendingRetirement.AlreadyRetiring
                    } else {
                        state = current.copy(retiring = true)
                        PendingRetirement.Owned(current.descriptor)
                    }
                }
                is HandoffState.AwaitingPublish,
                is HandoffState.Ready,
                is HandoffState.Claimed,
                is HandoffState.CancelledAwaiting,
                is HandoffState.CancelledSettled,
                -> PendingRetirement.None
            }
        }

    private fun completePendingRetirement(
        pending: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        settled: Boolean,
    ) {
        synchronized(this) {
            val current = state
            if (current !is HandoffState.CancelledHolding || current.descriptor !== pending) return
            state = if (settled) {
                HandoffState.CancelledSettled(current.producerDone)
            } else {
                current.copy(retiring = false)
            }
        }
    }

    @IgnorableReturnValue
    private fun retirePending(): Boolean {
        val pending = when (val claim = claimPendingRetirement()) {
            PendingRetirement.AlreadyRetiring -> return false
            PendingRetirement.None -> return true
            is PendingRetirement.Owned -> claim.descriptor
        }
        var settled = false
        try {
            retire(pending)
            settled = true
        } catch (nativeFailure: NativeCloseFailure) {
            settled = true
            throw nativeFailure
        } finally {
            completePendingRetirement(pending, settled)
        }
        return true
    }

    data class AcceptHooks(
        val active: () -> Boolean = { true },
        val onCreated: (AcceptedSocketHandoff) -> Unit = {},
        val onClaimed: (AcceptedSocketHandoff) -> Unit = {},
        val onRollback: (ResourceRetirement, AcceptedSocketHandoff) -> Unit = { _, _ -> },
        val onFinallyTerminated: (AcceptedSocketHandoff) -> Unit = {},
    )

    companion object {
        fun acceptWithin(
            listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            socketPath: String,
            deadline: Deadline,
            sockets: SocketManager,
            label: String,
            pollSliceMs: Int,
            isAlive: () -> Boolean,
            terminate: () -> Unit,
            hooks: AcceptHooks = AcceptHooks(),
        ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            if (sockets === RealSocketManager) {
                acceptNonblockingEpoll(listener, deadline, sockets, label, pollSliceMs, isAlive, terminate, hooks)
            } else {
                acceptWithVirtualThreadFallback(listener, socketPath, deadline, sockets, label, pollSliceMs, isAlive, terminate, hooks)
            }

        private class EpollAcceptState(
            private val listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ) {
            private val waitLock = Any()
            private var poller: SubprocessEpollPoller? = null
            private var token: Long = 0L
            private var registered: Boolean = false
            private var pending: CompletableFuture<Int>? = null
            private val registration = PollerRegistration.Socket { revents ->
                val waiter = synchronized(waitLock) { pending.also { pending = null } }
                waiter?.complete(revents)
            }

            fun armWaiter(): CompletableFuture<Int> {
                val waiter = CompletableFuture<Int>()
                val activePoller = poller ?: SubprocessEpollPoller.shared().also {
                    poller = it
                    token = it.allocateToken()
                }
                synchronized(waitLock) { pending = waiter }
                val mask = NativeConstants.EPOLLIN or NativeConstants.EPOLLONESHOT
                if (!registered) {
                    activePoller.register(token, listener, mask, registration)
                    registered = true
                } else {
                    activePoller.rearm(token, listener, mask)
                }
                return waiter
            }

            fun clearWaiter(waiter: CompletableFuture<Int>) {
                synchronized(waitLock) { if (pending === waiter) pending = null }
            }

            fun unregister() {
                val activePoller = poller ?: return
                if (!registered) return
                registered = false
                activePoller.unregister(token, listener)
            }
        }

        private fun acceptNonblockingEpoll(
            listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            deadline: Deadline,
            sockets: SocketManager,
            label: String,
            pollSliceMs: Int,
            isAlive: () -> Boolean,
            terminate: () -> Unit,
            hooks: AcceptHooks,
        ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
            val handoff = AcceptedSocketHandoff(sockets::close)
            hooks.onCreated(handoff)
            val epollState = EpollAcceptState(listener)
            return try {
                ResourceRetirement.runWithFailureRollback(
                    action = {
                        NonblockingUnixStream.setNonblocking(LinuxNative.snapshot().raw, listener).getOrThrow("$label listener O_NONBLOCK")
                        acceptLoop(epollState, handoff, listener, deadline, sockets, label, pollSliceMs, isAlive, hooks)
                    },
                    rollback = {
                        attempt { handoff.cancel() }
                        attempt { terminate() }
                        handoff.completeProducer()
                        hooks.onRollback(this, handoff)
                    },
                )
            } finally {
                epollState.unregister()
                handoff.completeProducer()
                hooks.onFinallyTerminated(handoff)
            }
        }

        private fun acceptLoop(
            epollState: EpollAcceptState,
            handoff: AcceptedSocketHandoff,
            listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            deadline: Deadline,
            sockets: SocketManager,
            label: String,
            pollSliceMs: Int,
            isAlive: () -> Boolean,
            hooks: AcceptHooks,
        ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
            while (true) {
                checkAcceptActive(deadline, label, isAlive, hooks.active)
                val accepted = tryAcceptOnce(sockets, listener)
                if (accepted != null) {
                    handoff.publish(accepted)
                    handoff.completeProducer()
                    return checkNotNull(handoff.claim()).also { hooks.onClaimed(handoff) }
                }
                val waiter = epollState.armWaiter()
                awaitAcceptWaiter(waiter, deadline, label, pollSliceMs, isAlive, hooks.active)
                epollState.clearWaiter(waiter)
            }
        }

        private fun checkAcceptActive(
            deadline: Deadline,
            label: String,
            isAlive: () -> Boolean,
            active: () -> Boolean,
        ) {
            check(active()) { "$label connection cancelled" }
            check(isAlive()) { "$label exited before connecting" }
            check(deadline.remainingMillis() > 0) { "$label connection timed out" }
        }

        private fun tryAcceptOnce(
            sockets: SocketManager,
            listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? =
            try {
                sockets.accept(listener)
            } catch (syscall: NativeSyscallException) {
                if (syscall.errno == NativeConstants.EAGAIN || syscall.errno == NativeConstants.EINTR) null else throw syscall
            }

        private fun awaitAcceptWaiter(
            waiter: CompletableFuture<Int>,
            deadline: Deadline,
            label: String,
            pollSliceMs: Int,
            isAlive: () -> Boolean,
            active: () -> Boolean,
        ) {
            while (true) {
                check(active()) { "$label connection cancelled" }
                check(isAlive()) { "$label exited before connecting" }
                val remaining = deadline.remainingMillis()
                check(remaining > 0) { "$label connection timed out" }
                try {
                    val _ = waiter.get(minOf(remaining, pollSliceMs).toLong(), TimeUnit.MILLISECONDS)
                    return
                } catch (_: TimeoutException) {
                    // Re-check liveness, cancellation, and shared deadline.
                } catch (failed: ExecutionException) {
                    throw (failed.cause ?: failed)
                }
            }
        }

        private fun acceptWithVirtualThreadFallback(
            listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            socketPath: String,
            deadline: Deadline,
            sockets: SocketManager,
            label: String,
            pollSliceMs: Int,
            isAlive: () -> Boolean,
            terminate: () -> Unit,
            hooks: AcceptHooks,
        ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
            val executor = Executors.newVirtualThreadPerTaskExecutor()
            val handoff = AcceptedSocketHandoff(sockets::close)
            hooks.onCreated(handoff)
            return try {
                val accepted = executor.submit {
                    try {
                        handoff.publish(sockets.accept(listener))
                    } finally {
                        handoff.completeProducer()
                    }
                }
                ResourceRetirement.runWithFailureRollback(
                    action = {
                        awaitClaim(handoff, accepted, deadline, label, pollSliceMs, isAlive, hooks.active)
                            .also { hooks.onClaimed(handoff) }
                    },
                    rollback = {
                        attempt { handoff.cancel() }
                        attempt { terminate() }
                        try {
                            SocketChannel.open(UnixDomainSocketAddress.of(socketPath)).use { }
                        } catch (pokeFailure: IOException) {
                            record(pokeFailure)
                        }
                        accepted.cancel(true)
                        hooks.onRollback(this, handoff)
                    },
                )
            } finally {
                executor.shutdownNow()
                val terminated =
                    try {
                        executor.awaitTermination(TERMINATION_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        executor.isTerminated
                    }
                // A task cancelled before dispatch never runs the producer's finally.
                if (terminated) {
                    handoff.completeProducer()
                    hooks.onFinallyTerminated(handoff)
                }
            }
        }

        private const val TERMINATION_TIMEOUT_MS: Long = 1_000L

        private fun awaitClaim(
            handoff: AcceptedSocketHandoff,
            accepted: Future<*>,
            deadline: Deadline,
            label: String,
            pollSliceMs: Int,
            isAlive: () -> Boolean,
            active: () -> Boolean,
        ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
            while (true) {
                check(active()) { "$label connection cancelled" }
                handoff.claim()?.let { return it }
                check(isAlive()) { "$label exited before connecting" }
                val remaining = deadline.remainingMillis()
                check(remaining > 0) { "$label connection timed out" }
                try {
                    accepted.get(minOf(remaining, pollSliceMs).toLong(), TimeUnit.MILLISECONDS)
                } catch (_: TimeoutException) {
                    // Re-check liveness, cancellation, and shared deadline.
                } catch (failed: ExecutionException) {
                    throw (failed.cause ?: failed)
                }
            }
        }
    }
}
