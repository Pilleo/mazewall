package dev.mazewall.platform.lifecycle

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.openPath
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import kotlin.test.*

/**
 * Every descriptor integer used here comes from a real open the test owns.
 * Minting tokens around INVENTED integers performs real close(int) syscalls in
 * the shared test JVM and has destroyed unrelated resources (e.g. the lazily
 * opened /dev/urandom fd), surfacing as EBADF in unrelated SecureRandom users.
 */
@GuardProcessDescriptors
class FileDescriptorReproductionTest {
    companion object {
        context(arena: NativeArena)
        private fun realFd(): Int =
            when (val res = openPath("/dev/null", OpenFlags.RDONLY)) {
                is LinuxNative.SyscallResult.Success -> res.value.toInt()
                else -> error("open(/dev/null) failed: $res")
            }

        private fun <T> withArena(block: NativeArena.() -> T): T = NativeArena.ofConfined().use(block)
    }

    @Test
    fun `file descriptor is strictly immutable and returns closed type`(): Unit =
        withArena {
        val fd = TestFileDescriptors
            .adopt(realFd(), FileDescriptorRole.Generic)
        val value = fd.value

        assertFalse(AutoCloseable::class.java.isInstance(fd), "FileDescriptor should not directly be AutoCloseable")

        val closedFd = fd.close()
        assertEquals(value, closedFd.value)
        assertFalse(fd.isValid)
        assertFalse(closedFd.isValid)

        assertTrue(closedFd.isClosedType())
    }

    @Test
    fun `leftover Open token cannot reach the kernel after close or reuse`(): Unit =
        withArena {
        val first = realFd()
        val leftover = TestFileDescriptors
            .adopt(first, FileDescriptorRole.Generic)
        leftover.close()

        val denied = leftover.ebadfUnlessLive()
        assertNotNull(denied)
        assertTrue(denied is LinuxNative.SyscallResult.Error)
        assertEquals(dev.mazewall.ffi.NativeConstants.EBADF, denied.errno)

        // The kernel hands back the just-closed lowest integer; adopting it proves
        // generation separation between the leftover token and the new owner.
        val reusedInt = realFd()
        val reused = TestFileDescriptors
            .adopt(reusedInt, FileDescriptorRole.Generic)
        assertTrue(reused.isLiveForIo())
        assertFalse(leftover.isLiveForIo())
        assertNull(reused.ebadfUnlessLive())
        reused.close()
    }
}
