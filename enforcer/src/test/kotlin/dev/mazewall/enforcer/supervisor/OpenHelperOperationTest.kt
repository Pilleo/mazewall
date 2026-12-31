package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class OpenHelperOperationTest {
    @Test
    fun `native open receives original flags mode resolve and imported directory`() {
        val fixture = SupervisorBoundaryFixture()
        fixture.engine.fileSystem.onOpenat2 = { fd, _, how, size ->
            assertEquals(52702, fd.value)
            assertEquals(24L, size)
            assertEquals(524353L, how.readLong(0))
            assertEquals(416L, how.readLong(8))
            assertEquals(9L, how.readLong(16))
            SupervisorBoundaryFixture.success(51002)
        }
        SupervisorOwnedFd(TestFileDescriptors.replace<FileDescriptorRole.Generic>(52702), fixture.engine.fileSystem).retireAfter { directory ->
            NativeArena.ofConfined().use { arena ->
                val result = with(arena) { SocketOperationExecutor(fixture.engine).execute(SocketOperation.OpenAt2("target", 524353, 416, 9), directory) }
                assertInstanceOf(SocketHelperResult.Opened::class.java, result).dispose()
            }
        }
        assertEquals(listOf(51002, 52702), fixture.closed)
    }
}
