@file:Suppress("INVISIBLE_MEMBER", "INVISIBLE_REFERENCE")

package io.mazewall.platform.subprocess

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.internal.RealNativeEngine
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readLong
import io.mazewall.ffi.memory.readString
import io.mazewall.ffi.memory.writeInt
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.UnsupportedNativeSubprocess
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

class SubprocessFdPlanTest {
    @Test
    fun `normalizeChildStdioFd keeps descriptors above 2 and duplicates low descriptors above 2`() {
        val engine = MockNativeEngine()
        val high = TestFileDescriptors.adopt(9, FileDescriptorRole.Pipe)
        assertSame(high, normalizeChildStdioFd(engine, high, FileDescriptorRole.Pipe))

        val closed = mutableListOf<Int>()
        engine.fcntlResult = LinuxNative.SyscallResult.Success(14L)
        engine.fileSystem.onClose = { fd ->
            closed += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }
        val low = TestFileDescriptors.adopt(1, FileDescriptorRole.Pipe)
        val normalized = normalizeChildStdioFd(engine, low, FileDescriptorRole.Pipe)
        assertEquals(14, normalized.value)
        assertEquals(listOf(1), closed)
    }

    @Test
    fun `normalizeChildStdioFd rolls back duplicate descriptor if original close fails`() {
        val engine = MockNativeEngine()
        val closed = mutableListOf<Int>()
        engine.fcntlResult = LinuxNative.SyscallResult.Success(15L)
        engine.fileSystem.onClose = { fd ->
            closed += fd.value
            if (fd.value == 2) {
                LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        val low = TestFileDescriptors.adopt(2, FileDescriptorRole.Pipe)
        assertThrows<RuntimeException> {
            normalizeChildStdioFd(engine, low, FileDescriptorRole.Pipe)
        }
        assertEquals(listOf(2, 15), closed)
    }

    @Test
    fun `isHostFdOpen probes F_GETFD accurately`() {
        val engine = MockNativeEngine()
        engine.fcntlResult = LinuxNative.SyscallResult.Success(0L)
        assertTrue(isHostFdOpen(engine, 1))

        engine.fcntlResult = LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
        assertFalse(isHostFdOpen(engine, 1))
    }

    @Test
    fun `SubprocessFileActionsPlan registers addchdir_np dup2s and close strategy strictly last`() {
        val engine = MockNativeEngine()
        val trace = mutableListOf<String>()
        engine.subprocess.onPosixSpawnFileActionsAddChdirNp = { _, pathSeg ->
            trace += "chdir:${pathSeg.readString(0L)}"
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPosixSpawnFileActionsAddDup2 = { _, src, dst ->
            trace += "dup2:$src->$dst"
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPosixSpawnFileActionsAddCloseFromNp = { _, fromFd ->
            trace += "closefrom:$fromFd"
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPosixSpawnFileActionsAddClose = { _, fd ->
            trace += "close:$fd"
            LinuxNative.SyscallResult.Success(0L)
        }

        NativeArena.ofConfined().use { arena ->
            val actions = arena.allocate(Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
            SubprocessFileActionsPlan(
                workingDir = "/work",
                dup2Bindings = listOf(Dup2Binding(10, 0), Dup2Binding(11, 1), Dup2Binding(12, 2)),
                closeStrategy = ChildCloseStrategy.CloseFrom(),
            ).applyTo(engine, arena, actions)
            assertEquals(
                listOf("chdir:/work", "dup2:10->0", "dup2:11->1", "dup2:12->2", "closefrom:3"),
                trace,
            )

            trace.clear()
            SubprocessFileActionsPlan(
                workingDir = "/alt",
                dup2Bindings = listOf(Dup2Binding(5, 1)),
                closeStrategy = ChildCloseStrategy.ExplicitCloses(listOf(4, 7)),
            ).applyTo(engine, arena, actions)
            assertEquals(
                listOf("chdir:/alt", "dup2:5->1", "close:4", "close:7"),
                trace,
            )
        }

        assertThrows<IllegalArgumentException> { Dup2Binding(2, 0) }
        assertThrows<IllegalArgumentException> { Dup2Binding(3, 3) }
        assertThrows<IllegalArgumentException> { ChildCloseStrategy.CloseFrom(2) }
        assertThrows<IllegalArgumentException> { ChildCloseStrategy.ExplicitCloses(listOf(2)) }
        assertThrows<IllegalArgumentException> {
            SubprocessFileActionsPlan(
                workingDir = "/work",
                dup2Bindings = listOf(Dup2Binding(4, 3)),
                closeStrategy = ChildCloseStrategy.CloseFrom(3),
                minUnreservedFd = 4,
            )
        }
        assertThrows<IllegalArgumentException> {
            SubprocessFileActionsPlan(
                workingDir = "/work",
                dup2Bindings = listOf(Dup2Binding(3, 0)),
                closeStrategy = ChildCloseStrategy.CloseFrom(4),
                minUnreservedFd = 4,
            )
        }
        assertThrows<IllegalArgumentException> {
            SubprocessFileActionsPlan(
                workingDir = "/work",
                dup2Bindings = listOf(Dup2Binding(4, 3)),
                closeStrategy = ChildCloseStrategy.ExplicitCloses(listOf(3, 5)),
                minUnreservedFd = 4,
            )
        }

        NativeArena.ofConfined().use { arena ->
            val actions = arena.allocate(Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
            trace.clear()
            SubprocessFileActionsPlan(
                workingDir = "/proxy",
                dup2Bindings = listOf(Dup2Binding(10, 0), Dup2Binding(11, 3)),
                closeStrategy = ChildCloseStrategy.CloseFrom(4),
                minUnreservedFd = 4,
            ).applyTo(engine, arena, actions)
            assertEquals(
                listOf("chdir:/proxy", "dup2:10->0", "dup2:11->3", "closefrom:4"),
                trace,
            )
        }
    }

    @Test
    fun `configureDefaultSpawnAttr sets pgroup empty sigmask and SIGPIPE default`() {
        val engine = MockNativeEngine()
        var recordedFlags: Short = 0
        var recordedPgroup = -1
        var sigmaskSetCalls = 0
        var sigdefaultSetCalls = 0
        val signalsAdded = mutableListOf<Int>()

        engine.subprocess.onPosixSpawnAttrSetFlags = { _, flags ->
            recordedFlags = flags
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPosixSpawnAttrSetPgroup = { _, pgroup ->
            recordedPgroup = pgroup
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onSigAddSet = { _, sig ->
            signalsAdded += sig
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPosixSpawnAttrSetSigmask = { _, _ ->
            sigmaskSetCalls++
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPosixSpawnAttrSetSigdefault = { _, _ ->
            sigdefaultSetCalls++
            LinuxNative.SyscallResult.Success(0L)
        }

        NativeArena.ofConfined().use { arena ->
            val attr = arena.allocate(Layouts.POSIX_SPAWNATTR_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
            configureDefaultSpawnAttr(engine, arena, attr)
        }

        val expectedFlags = (
            NativeConstants.POSIX_SPAWN_SETPGROUP.toInt() or
                NativeConstants.POSIX_SPAWN_SETSIGMASK.toInt() or
                NativeConstants.POSIX_SPAWN_SETSIGDEF.toInt()
        ).toShort()
        assertEquals(expectedFlags, recordedFlags)
        assertEquals(0, recordedPgroup)
        assertEquals(listOf(NativeConstants.SIGPIPE), signalsAdded)
        assertEquals(1, sigmaskSetCalls)
        assertEquals(1, sigdefaultSetCalls)
    }

    @Test
    fun `SubprocessSpawnHelper destroys attr and actions on both success and direct errno failure`() {
        val engine = MockNativeEngine()
        var attrDestroyed = 0
        var actionsDestroyed = 0
        engine.subprocess.spawnedPid = 7788
        engine.subprocess.onPosixSpawnAttrDestroy = {
            attrDestroyed++
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPosixSpawnFileActionsDestroy = {
            actionsDestroyed++
            LinuxNative.SyscallResult.Success(0L)
        }

        val plan = SubprocessFileActionsPlan("/tmp", emptyList(), ChildCloseStrategy.CloseFrom())
        val pid = SubprocessSpawnHelper.spawn(engine, "/bin/true", listOf("/bin/true"), listOf("LANG=C.UTF-8"), plan)
        assertEquals(7788, pid)
        assertEquals(1, attrDestroyed)
        assertEquals(1, actionsDestroyed)

        engine.subprocess.onPosixSpawn = { _, _, _, _, _, _ ->
            LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
        }
        val ioEx = assertThrows<IOException> {
            SubprocessSpawnHelper.spawn(engine, "/missing", listOf("/missing"), emptyList(), plan)
        }
        assertTrue(ioEx.message!!.contains("ENOENT"))
        assertEquals(2, attrDestroyed)
        assertEquals(2, actionsDestroyed)
    }

    @Test
    fun `real spawnCapabilities probes glibc np symbols and unsupported fallback returns ENOSYS`() {
        val caps = RealNativeEngine.subprocess.spawnCapabilities()
        assertTrue(caps.hasAddChdirNp)
        assertTrue(caps.hasAddCloseFromNp)

        val fallback = object : NativeEngine by MockNativeEngine() {
            override val subprocess = UnsupportedNativeSubprocess
        }.subprocess
        assertFalse(fallback.spawnCapabilities().hasAddChdirNp)
        assertFalse(fallback.spawnCapabilities().hasAddCloseFromNp)
        assertEquals(
            LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(NativeConstants.ENOSYS, -1L),
            fallback.epollCreate1(0),
        )
        assertEquals(
            LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(NativeConstants.ENOSYS, -1L),
            fallback.closeRange(3, 10, 0),
        )
    }

    @Test
    fun `spawnWithCloseSink registers extra closes only under ExplicitCloses`() {
        val engine = MockNativeEngine()
        val extraClosed = mutableListOf<Int>()
        engine.subprocess.spawnedPid = 4321
        engine.subprocess.onPosixSpawnFileActionsAddClose = { _, fd ->
            extraClosed += fd
            LinuxNative.SyscallResult.Success(0L)
        }

        val explicitReq =
            SubprocessSpawnRequest(
                engine = engine,
                executablePath = "/bin/true",
                argvStrings = listOf("/bin/true"),
                envpStrings = emptyList(),
                fileActionsPlan = SubprocessFileActionsPlan("/tmp", emptyList(), ChildCloseStrategy.ExplicitCloses(listOf(5))),
            )
        val pidExplicit =
            SubprocessSpawnHelper.spawnWithCloseSink(explicitReq) { sink ->
                sink.addExtraClose(9)
            }
        assertEquals(4321, pidExplicit)
        assertEquals(listOf(5, 9), extraClosed)

        extraClosed.clear()
        val proxyExplicitReq =
            SubprocessSpawnRequest(
                engine = engine,
                executablePath = "/bin/true",
                argvStrings = listOf("/bin/true"),
                envpStrings = emptyList(),
                fileActionsPlan =
                    SubprocessFileActionsPlan(
                        workingDir = "/tmp",
                        dup2Bindings = listOf(Dup2Binding(10, 3)),
                        closeStrategy = ChildCloseStrategy.ExplicitCloses(listOf(5)),
                        minUnreservedFd = 4,
                    ),
            )
        SubprocessSpawnHelper.spawnWithCloseSink(proxyExplicitReq) { sink ->
            // Slot 3 is the reserved inherited proxy FD; must NOT be emitted as an extra close.
            sink.addExtraClose(3)
            sink.addExtraClose(9)
        }
        assertEquals(listOf(5, 9), extraClosed)

        extraClosed.clear()
        val closeFromReq =
            explicitReq.copy(
                fileActionsPlan = SubprocessFileActionsPlan("/tmp", emptyList(), ChildCloseStrategy.CloseFrom()),
            )
        SubprocessSpawnHelper.spawnWithCloseSink(closeFromReq) { sink ->
            sink.addExtraClose(9)
        }
        assertEquals(emptyList<Int>(), extraClosed)
    }

    @Test
    fun `connectUnixSocketNoFollow opens O_PATH retries EINTR clears O_NONBLOCK and rolls back on failure`() {
        val engine = MockNativeEngine()
        val closed = mutableListOf<Int>()
        val fcntls = mutableListOf<Pair<Int, Long>>()
        val connectAttempts = AtomicInteger(0)
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(40L) }
        engine.fileSystem.onClose = { fd ->
            closed += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.networking.onSocket = { _, _, _ -> LinuxNative.SyscallResult.Success(41L) }
        engine.networking.onConnect = { _, _, _ ->
            if (connectAttempts.incrementAndGet() == 1) {
                LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        engine.onFcntl = { _, cmd, arg ->
            fcntls += cmd to arg
            if (cmd == NativeConstants.F_GETFL) {
                LinuxNative.SyscallResult.Success(NativeConstants.O_NONBLOCK)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }

        val connected = connectUnixSocketNoFollow(engine, "/tmp/test-proxy.sock")
        assertEquals(41, connected.value)
        assertEquals(listOf(40), closed)
        assertEquals(listOf(NativeConstants.F_GETFL to 0L, NativeConstants.F_SETFL to 0L), fcntls)

        // Rollback when connect fails with ECONNREFUSED: both client socket and O_PATH FD close cleanly.
        closed.clear()
        engine.networking.onConnect = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.ECONNREFUSED, -1L) }
        assertThrows<IOException> {
            connectUnixSocketNoFollow(engine, "/tmp/refused.sock")
        }
        assertTrue(41 in closed)
        assertTrue(40 in closed)
    }

    @Test
    fun `SubprocessEpollPoller enqueueUnrestrictedTask dispatches off the poller wakeup path`() {
        val seenThreads = mutableListOf<String>()
        val latch = java.util.concurrent.CountDownLatch(1)
        val executor =
            java.util.concurrent.Executor { runnable ->
                seenThreads += Thread.currentThread().name
                runnable.run()
                latch.countDown()
            }
        SubprocessEpollPoller(RealNativeEngine, executor, threadName = "test-poller-unrestricted").use { poller ->
            poller.enqueueUnrestrictedTask {}
            assertTrue(latch.await(5, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals(listOf("test-poller-unrestricted"), seenThreads)
        }
    }

    @Test
    fun `CloseRangeUnshare skips close file actions and invokes close_range before posix_spawn`() {
        val engine = MockNativeEngine()
        val events = mutableListOf<String>()
        engine.subprocess.onPosixSpawnFileActionsAddCloseFromNp = { _, _ ->
            error("CloseRangeUnshare must not invoke addclosefrom_np")
        }
        engine.subprocess.onPosixSpawnFileActionsAddClose = { _, _ ->
            error("CloseRangeUnshare must not invoke addclose")
        }
        engine.subprocess.onCloseRange = { first, last, flags ->
            events += "close_range:$first:$last:$flags"
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPosixSpawn = { pidOut, _, _, _, _, _ ->
            events += "posix_spawn"
            pidOut.writeInt(0L, 6161)
            LinuxNative.SyscallResult.Success(0L)
        }

        val plan = SubprocessFileActionsPlan("/tmp", emptyList(), ChildCloseStrategy.CloseRangeUnshare(4), minUnreservedFd = 4)
        val pid = SubprocessSpawnHelper.spawn(engine, "/bin/true", listOf("/bin/true"), emptyList(), plan)
        assertEquals(6161, pid)
        assertEquals(
            listOf(
                "close_range:4:-1:${NativeConstants.CLOSE_RANGE_UNSHARE or NativeConstants.CLOSE_RANGE_CLOEXEC}",
                "posix_spawn",
            ),
            events,
        )
        assertThrows<IllegalArgumentException> { ChildCloseStrategy.CloseRangeUnshare(2) }
        assertThrows<IllegalArgumentException> {
            SubprocessFileActionsPlan("/tmp", emptyList(), ChildCloseStrategy.CloseRangeUnshare(3), minUnreservedFd = 4)
        }
    }

    @Test
    fun `RealNativeEngine getOpenFileLimit reads bounded RLIMIT_NOFILE without procfs`() {
        NativeArena.ofConfined().use { arena ->
            val bounds = arena.allocate(2L * Long.SIZE_BYTES, Long.SIZE_BYTES.toLong())
            val res = RealNativeEngine.process.getOpenFileLimit(bounds)
            assertTrue(res is LinuxNative.SyscallResult.Success)
            val soft = bounds.readLong(0L)
            val hard = bounds.readLong(Long.SIZE_BYTES.toLong())
            assertTrue(soft > 0L && hard >= soft, "invalid RLIMIT_NOFILE soft=$soft hard=$hard")
        }
    }
}
