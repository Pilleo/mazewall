package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class SocketHelperCancellationTest {
    @Test
    fun `session cancellation kills a helper blocked in native accept and allows replacement`() {
        val helpers = CopyOnWriteArrayList<ProcessHandle>()
        val started = CountDownLatch(1)
        SocketHelperPool(1, 1) {
            SocketHelperProcess.start().also {
                helpers += it.processHandle
                started.countDown()
            }
        }.retireAfter { pool ->
            val session = pool.session()
            val listening = (SupervisorDescriptorResult.from(LinuxNative.networking.socket(2, 1 or 524288, 0), LinuxNative) as SupervisorDescriptorResult.Opened).descriptor
            NativeArena.ofConfined().use { arena ->
                val bytes = byteArrayOf(2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
                val address = arena.allocate(16)
                ManagedSegment.copy(bytes, 0, address, 0, 16)
                assertTrue(LinuxNative.networking.bind(listening.handle, address, 16) is LinuxNative.SyscallResult.Success)
                assertTrue(LinuxNative.networking.listen(listening.handle, 1) is LinuxNative.SyscallResult.Success)
            }
            val result = session.submit(SocketOperation.Accept(0), listening)
            assertTrue(started.await(10, TimeUnit.SECONDS))
            assertFalse(result.isDone)
            session.retire()
            assertTrue(result.isCompletedExceptionally)
            assertFalse(listening.handle.isLiveForIo())
            pool.session().retireAfter { replacement ->
                val udp = (SupervisorDescriptorResult.from(LinuxNative.networking.socket(2, 2 or 524288, 0), LinuxNative) as SupervisorDescriptorResult.Opened).descriptor
                val target = byteArrayOf(2, 0, 0, 9, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
                assertEquals(SocketHelperResult.Connected, replacement.submit(SocketOperation.Connect(target), udp).get(10, TimeUnit.SECONDS))
            }
        }
        assertEquals(2, helpers.size)
        assertTrue(helpers.none { it.isAlive }, "cancelled helper must be reaped")
    }

    @Test
    fun `late accepted descriptor is disposed without publication`() {
        val fixture = SupervisorBoundaryFixture()
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val source = SupervisorOwnedFd(
            TestFileDescriptors
            .replace<io.mazewall.platform.fd.FileDescriptorRole.Generic>(52200),
                fixture.engine.fileSystem,
        )
        val accepted = SupervisorOwnedFd(
            TestFileDescriptors
            .replace<io.mazewall.platform.fd.FileDescriptorRole.Generic>(52201),
                fixture.engine.fileSystem,
        )
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult {
                    started.countDown()
                    assertTrue(release.await(5, TimeUnit.SECONDS))
                    return SocketHelperResult.Accepted(accepted, byteArrayOf(), 0)
                }

                override fun retire() {
                    release.countDown()
                }
            }
        }.retireAfter { pool ->
            val session = pool.session()
            val result = session.submit(SocketOperation.Accept(0), source)
            assertTrue(started.await(5, TimeUnit.SECONDS))
            session.retire()
            assertTrue(result.isCompletedExceptionally)
        }
        assertEquals(listOf(52200, 52201), fixture.closed)
    }

    companion object {
        @JvmStatic
        @AfterAll
        fun closeSharedPoller() {
            io.mazewall.platform.subprocess.SubprocessEpollPoller
                .closeSharedIfInitialized()
        }
    }
}
