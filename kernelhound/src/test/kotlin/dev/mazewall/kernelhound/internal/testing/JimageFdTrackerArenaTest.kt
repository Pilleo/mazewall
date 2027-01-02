package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Unit tests for [JimageState] transitions and loop-scoped confined arena reuse in [JimageFdTracker].
 */
class JimageFdTrackerArenaTest {
    @Test
    fun `tracker models JimageState Active and Revoked and reuses loop-scoped confined arena`() {
        val arch = Arch.current()
        val pread64Nr = Syscall.PREAD64.numberFor(arch)
        val closeNr = Syscall.CLOSE.numberFor(arch)
        val engine = MockNativeEngine()
        engine.fileSystem.onOpen = { path, _, _ ->
            when (readCString(path)) {
                "/proc/4242/task/4243/status" -> LinuxNative.SyscallResult.Success(77L)
                "/proc/4242/task/5000/status" -> LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                else -> LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
            }
        }
        engine.fileSystem.onClose = { LinuxNative.SyscallResult.Success(0L) }

        NativeArena.ofConfined().use { loopArena ->
            val pathBuf = loopArena.allocate(128L, 1L)
            val tracker = JimageFdTracker(engine, arch, parentPid = 4242, initialJimageFd = 11)
            assertEquals(JimageState.Active(11), tracker.stateForTest())
            assertEquals(11, tracker.activeFdForTest())

            repeat(5) {
                assertTrue(tracker.shouldBypassPread64(pread64Nr, pid = 4243, arg0 = 11L, pathBuf = pathBuf))
                assertFalse(tracker.shouldBypassPread64(pread64Nr, pid = 5000, arg0 = 11L, pathBuf = pathBuf))
            }

            val notifBuf = loopArena.allocate(Layouts.SECCOMP_NOTIF_SIZE, 8L)
            notifBuf.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 11L)

            // Forked child close(11) does not revoke.
            tracker.handleRevocationSyscall(closeNr, pid = 5000, notifBuf = notifBuf, pathBuf = pathBuf)
            assertEquals(JimageState.Active(11), tracker.stateForTest())

            // Parent thread close(11) transitions permanently to Revoked.
            tracker.handleRevocationSyscall(closeNr, pid = 4243, notifBuf = notifBuf, pathBuf = pathBuf)
            assertEquals(JimageState.Revoked, tracker.stateForTest())
            assertEquals(-1, tracker.activeFdForTest())
            assertFalse(tracker.shouldBypassPread64(pread64Nr, pid = 4243, arg0 = 11L, pathBuf = pathBuf))
        }
    }

    @Test
    fun `negative initialJimageFd starts directly in Revoked state`() {
        val engine = MockNativeEngine()
        val tracker = JimageFdTracker(engine, Arch.current(), parentPid = 4242, initialJimageFd = -1)
        assertEquals(JimageState.Revoked, tracker.stateForTest())
        assertEquals(-1, tracker.activeFdForTest())
    }

    private fun readCString(seg: ManagedSegment): String {
        val bytes = ArrayList<Byte>()
        var idx = 0L
        while (idx < seg.byteSize()) {
            val b = seg.readByte(idx)
            if (b == 0.toByte()) break
            bytes += b
            idx++
        }
        return String(bytes.toByteArray(), Charsets.UTF_8)
    }
}
