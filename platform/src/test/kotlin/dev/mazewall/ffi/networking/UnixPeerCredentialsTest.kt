package dev.mazewall.ffi.networking

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class UnixPeerCredentialsTest {
    @Test
    fun `socket peer identity comes from the kernel`() {
        NativeArena.ofConfined().use { arena ->
            val pair = arena.allocate(2L * Int.SIZE_BYTES)
            val result = LinuxNative.networking
                .socketpair(1, 1 or NativeConstants.SOCK_CLOEXEC, 0, pair)
            result
                .getOrThrow("socketpair")
            val first = result.getFdOrThrow("first socket", FileDescriptorRole.UnixSocket)
            val second = result.getFdOrThrow("second socket", FileDescriptorRole.UnixSocket)
            try {
                val procSelf = Path.of("/proc/self")
                val uidAttribute = Files.getAttribute(procSelf, "unix:uid") as Number
                val gidAttribute = Files.getAttribute(procSelf, "unix:gid") as Number
                val expectedUid = uidAttribute.toLong()
                val expectedGid = gidAttribute.toLong()
                for (socket in listOf(first, second)) {
                    val actual = UnixPeerCredentials.observe(LinuxNative, socket)
                    assertEquals(ProcessHandle.current().pid(), actual.pid)
                    assertEquals(expectedUid, actual.uid)
                    assertEquals(expectedGid, actual.gid)
                    assertTrue(actual.pid > 0)
                    UnixPeerCredentials.verifyPeer(
                        engine = LinuxNative,
                        socket = socket,
                        expectedPid = ProcessHandle.current().pid(),
                        expectedUid = expectedUid,
                        expectedGid = expectedGid.toInt(),
                    )
                    assertFailsWith<SecurityException> {
                        UnixPeerCredentials.verifyPeer(
                            engine = LinuxNative,
                            socket = socket,
                            expectedPid = ProcessHandle.current().pid(),
                            expectedUid = expectedUid,
                            expectedGid = expectedGid.toInt() + 1,
                        )
                    }
                }
            } finally {
                LinuxNative.fileSystem.close(first)
                LinuxNative.fileSystem.close(second)
            }
        }
    }
}
