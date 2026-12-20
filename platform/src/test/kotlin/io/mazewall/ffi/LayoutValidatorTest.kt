package io.mazewall.ffi

import io.mazewall.*
import io.mazewall.enforcer.api.*
import io.mazewall.ffi.memory.EpollEventSegment
import io.mazewall.ffi.memory.LandlockNetPortAttrSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.SigInfoSegment
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.foreign.MemoryLayout
import java.lang.foreign.ValueLayout

class LayoutValidatorTest {
    @Test
    fun `validate passes cleanly on standard layouts`() {
        assertDoesNotThrow {
            LayoutValidator.validate()
        }
    }

    @Test
    fun `validateLayout detects size mismatch`() {
        val dummyLayout = MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("a"),
        )
        val ex = assertThrows(IllegalStateException::class.java) {
            LayoutValidator.validateLayout(dummyLayout, expectedSize = 8, expectedAlignment = 4) {
                assertOffset("a", 0)
            }
        }
        assertTrue(ex.message!!.contains("expected size 8 but got 4"))
    }

    @Test
    fun `validateLayout detects alignment mismatch`() {
        val dummyLayout = MemoryLayout.structLayout(
            ValueLayout.JAVA_LONG.withName("a"),
        )
        val ex = assertThrows(IllegalStateException::class.java) {
            LayoutValidator.validateLayout(dummyLayout, expectedSize = 8, expectedAlignment = 4) {
                assertOffset("a", 0)
            }
        }
        assertTrue(ex.message!!.contains("expected alignment 4 but got 8"))
    }

    @Test
    fun `validateLayout detects offset mismatch`() {
        val dummyLayout = MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("a"),
            ValueLayout.JAVA_INT.withName("b"),
        )
        val ex = assertThrows(IllegalStateException::class.java) {
            LayoutValidator.validateLayout(dummyLayout, expectedSize = 8, expectedAlignment = 4) {
                assertOffset("a", 0)
                assertOffset("b", 8) // Wrong offset, should be 4
            }
        }
        assertTrue(ex.message!!.contains("expected offset 8 but got 4"))
    }

    @Test
    fun `validateLayout detects missing field`() {
        val dummyLayout = MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("a"),
        )
        val ex = assertThrows(IllegalStateException::class.java) {
            LayoutValidator.validateLayout(dummyLayout, expectedSize = 4, expectedAlignment = 4) {
                assertOffset("nonexistent", 0)
            }
        }
        assertTrue(ex.message!!.contains("Field 'nonexistent' not found in layout"))
    }

    @Test
    fun `epollEventLayoutFor models x86_64 packed and aarch64 aligned layouts`() {
        val x86 = Layouts.epollEventLayoutFor(Arch.AMD64)
        assertEquals(12L, x86.byteSize())
        assertEquals(1L, x86.byteAlignment())
        assertEquals(0L, x86.byteOffset(MemoryLayout.PathElement.groupElement("events")))
        assertEquals(4L, x86.byteOffset(MemoryLayout.PathElement.groupElement("data")))

        val arm64 = Layouts.epollEventLayoutFor(Arch.AARCH64)
        assertEquals(16L, arm64.byteSize())
        assertEquals(8L, arm64.byteAlignment())
        assertEquals(0L, arm64.byteOffset(MemoryLayout.PathElement.groupElement("events")))
        assertEquals(8L, arm64.byteOffset(MemoryLayout.PathElement.groupElement("data")))

        val unknownArch = Arch.AMD64.copy(name = "riscv64")
        assertThrows(UnsupportedOperationException::class.java) {
            Layouts.epollEventLayoutFor(unknownArch)
        }
    }

    @Test
    fun `statLayoutFor models x86_64 and aarch64 layouts and rejects unknown arch`() {
        val x86 = Layouts.statLayoutFor(Arch.AMD64)
        assertEquals(144L, x86.byteSize())
        assertEquals(8L, x86.byteAlignment())
        assertEquals(0L, x86.byteOffset(MemoryLayout.PathElement.groupElement("st_dev")))
        assertEquals(8L, x86.byteOffset(MemoryLayout.PathElement.groupElement("st_ino")))
        assertEquals(24L, x86.byteOffset(MemoryLayout.PathElement.groupElement("st_mode")))

        val arm64 = Layouts.statLayoutFor(Arch.AARCH64)
        assertEquals(128L, arm64.byteSize())
        assertEquals(8L, arm64.byteAlignment())
        assertEquals(0L, arm64.byteOffset(MemoryLayout.PathElement.groupElement("st_dev")))
        assertEquals(8L, arm64.byteOffset(MemoryLayout.PathElement.groupElement("st_ino")))
        assertEquals(16L, arm64.byteOffset(MemoryLayout.PathElement.groupElement("st_mode")))

        val unknownArch = Arch.AMD64.copy(name = "riscv64")
        assertThrows(UnsupportedOperationException::class.java) {
            Layouts.statLayoutFor(unknownArch)
        }
    }

    @Test
    fun `tcpInfoPrefix layout matches fixed 216-byte Linux UAPI prefix`() {
        val tcpInfo = Layouts.TCP_INFO_PREFIX
        assertEquals(216L, tcpInfo.byteSize())
        assertEquals(8L, tcpInfo.byteAlignment())
        assertEquals(0L, tcpInfo.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_state")))
        assertEquals(144L, tcpInfo.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_notsent_bytes")))
        assertEquals(200L, tcpInfo.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_bytes_sent")))
        assertEquals(208L, tcpInfo.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_bytes_retrans")))
    }

    @Test
    fun `subprocess segment wrappers round-trip fields inside confined arena`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val netPort = LandlockNetPortAttrSegment.allocate()
                netPort.setAllowedAccess(3L)
                netPort.setPort(443L)
                assertEquals(3L, netPort.getAllowedAccess())
                assertEquals(443L, netPort.getPort())
            }

            val sigInfo = SigInfoSegment.allocate(arena)
            assertEquals(128L, sigInfo.managed.byteSize())
            assertEquals(0, sigInfo.getSiSigno())
            assertEquals(0, sigInfo.getSiErrno())
            assertEquals(0, sigInfo.getSiCode())
            assertEquals(0, sigInfo.getSiPid())
            assertEquals(0, sigInfo.getSiUid())
            assertEquals(0, sigInfo.getSiStatus())

            val events = EpollEventSegment.allocateArray(arena, 2)
            events.setEvents(NativeConstants.EPOLLIN or NativeConstants.EPOLLONESHOT, 1)
            events.setData(0x123456789ABCDEF0L, 1)
            assertEquals(NativeConstants.EPOLLIN or NativeConstants.EPOLLONESHOT, events.getEvents(1))
            assertEquals(0x123456789ABCDEF0L, events.getData(1))
        }
    }
}
