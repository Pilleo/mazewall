package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.syscall.*
import dev.mazewall.portal.internal.AcceptedSocketHandoff
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class AcceptedSocketHandoffTest {
    @Test
    fun `pre-native retirement failure retains descriptor for one later retry`() {
        withSocketPair { accepted, peer ->
            var attempts = 0
            val handoff = AcceptedSocketHandoff { descriptor ->
                if (++attempts == 1) throw java.io.IOException("before close")
                RealSocketManager.close(descriptor)
            }
            handoff.publish(accepted)
            handoff.completeProducer()

            assertThrows(java.io.IOException::class.java) { handoff.cancel() }
            assertTrue(accepted.isLiveForIo())
            assertFalse(handoff.fullyRetired)

            assertTrue(handoff.cancel())
            assertFalse(accepted.isLiveForIo())
            assertEquals(2, attempts)
            if (peer.isLiveForIo()) RealSocketManager.close(peer)
        }
    }

    @Test
    fun `descriptor published after cancellation is closed instead of abandoned`() {
        withSocketPair { accepted, peer ->
            val mayPublish = CountDownLatch(1)
            val published = CountDownLatch(1)
            val handoff = AcceptedSocketHandoff(RealSocketManager::close)
            val executor = Executors.newSingleThreadExecutor()
            try {
                val producer = executor.submit {
                    mayPublish.await()
                    handoff.publish(accepted)
                    handoff.completeProducer()
                    published.countDown()
                }

                handoff.cancel()
                mayPublish.countDown()
                producer.get(2, TimeUnit.SECONDS)

                assertNull(handoff.claim())
                assertFalse(accepted.isLiveForIo(), "late accept result must be retired")
            } finally {
                executor.shutdownNow()
                if (peer.isLiveForIo()) RealSocketManager.close(peer)
            }
        }
    }

    private fun withSocketPair(
        action: (
            FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ) -> Unit,
    ) {
        NativeArena.ofConfined().use { arena ->
            val pair = arena.allocate(8)
            LinuxNative.networking.socketpair(1, 1 or NativeConstants.SOCK_CLOEXEC, 0, pair).getOrThrow("socketpair")
            val accepted = TestFileDescriptors
                .adopt(pair.readInt(0), FileDescriptorRole.UnixSocket)
            val peer = TestFileDescriptors
                .adopt(pair.readInt(4), FileDescriptorRole.UnixSocket)
            try {
                action(accepted, peer)
            } finally {
                if (accepted.isLiveForIo()) RealSocketManager.close(accepted)
                if (peer.isLiveForIo()) RealSocketManager.close(peer)
            }
        }
    }

    @Test
    fun `acceptWithin returns in bounded time when accept ignores interruption`() {
        withSocketPair { listener, peer ->
            val blockAccept = java.util.concurrent.CountDownLatch(1)
            val blockingSockets =
                object : dev.mazewall.platform.socket.SocketManager by RealSocketManager {
                    override fun accept(
                        serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
                        try {
                            blockAccept.await(5, TimeUnit.SECONDS)
                        } catch (_: InterruptedException) {
                            // Intentionally ignore interrupt to simulate uninterruptible accept().
                            java.util.concurrent.locks.LockSupport
                                .parkNanos(TimeUnit.SECONDS.toNanos(5))
                        }
                        throw java.io.IOException("accept aborted")
                    }
                }
            val startNanos = System.nanoTime()
            try {
                org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException::class.java) {
                    AcceptedSocketHandoff.acceptWithin(
                        listener = listener,
                        socketPath = "/nonexistent/mazewall-bounded-accept.sock",
                        deadline =
                            dev.mazewall.platform.lifecycle.Deadline
                                .afterMillis(100),
                        sockets = blockingSockets,
                        label = "bounded-test",
                        pollSliceMs = 50,
                        isAlive = { true },
                        terminate = {},
                    )
                }
                val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
                org.junit.jupiter.api.Assertions.assertTrue(
                    elapsedMs < 3_500L,
                    "acceptWithin must not wait indefinitely on uninterruptible accept (took ${elapsedMs}ms)",
                )
            } finally {
                blockAccept.countDown()
                if (peer.isLiveForIo()) RealSocketManager.close(peer)
            }
        }
    }
}
