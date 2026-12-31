package dev.mazewall.ffi.networking

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.internal.RawNativeTransfer
import dev.mazewall.ffi.internal.RealNativeEngine
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.native
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import org.junit.jupiter.api.Assertions.assertAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertDoesNotThrow
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.lang.foreign.ValueLayout
import java.util.stream.Stream

class RawManagedBoundaryValidationTest {
    @Test
    fun `managed protection calls validate the full address range`() {
        NativeArena.ofConfined().use { arena ->
            for (number in listOf(Arch.current()[Syscall.MPROTECT], Arch.current()[Syscall.PKEY_MPROTECT])) {
                val buffer = arena.allocate(16).asSlice(0, 8)
                val args = arrayOf<NativeArg>(NativeArg.MemoryArg(buffer), NativeArg.LongArg(8), NativeArg.LongArg(1), NativeArg.LongArg(-1), NativeArg.LongArg(0), NativeArg.LongArg(0))
                org.junit.jupiter.api
                    .assertDoesNotThrow {
                        dev.mazewall.ffi.internal.RawNativeTransfer
                        .validate(number.toLong(), args)
                    }
                args[1] = NativeArg.LongArg(9)
                assertThrows<IllegalArgumentException> {
                    dev.mazewall.ffi.internal.RawNativeTransfer
                    .validate(number.toLong(), args)
                }
            }
        }
    }

    @Test
    fun `correctly sized FIONREAD buffers still reach the kernel`() {
        NativeArena.ofConfined().use { arena ->
            val pair = RealNativeEngine.networking.socketpair(1, 1, 0, arena.allocate(8))
            val first = pair.getFdOrThrow("socketpair first")
            val second = pair.getFdOrThrow("socketpair second")
            try {
                val output = arena.allocate(4)
                assertEquals(0L, RealNativeEngine.raw.ioctl(first, 0x541b, output).getOrThrow("FIONREAD"))
                assertEquals(
                    0L,
                    RealNativeEngine.raw.syscall(Arch.current()[Syscall.IOCTL].toLong(), NativeArg.FdArg(first), NativeArg.LongArg(0x541b), NativeArg.MemoryArg(output)).getOrThrow("raw FIONREAD"),
                )
            } finally {
                RealNativeEngine.fileSystem.close(first)
                RealNativeEngine.fileSystem.close(second)
            }
        }
    }

    @Test
    fun `raw dispatch rejects managed arguments without a pointer schema`() {
        NativeArena.ofConfined().use { arena ->
            val memory = NativeArg.MemoryArg(arena.allocate(8))
            assertAll(
                { assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(Arch.current()[Syscall.GETPID].toLong(), memory) } },
                { assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(Arch.current()[Syscall.READ].toLong(), NativeArg.LongArg(-1), NativeArg.NullArg, memory) } },
            )
        }
    }

    @Test
    fun `raw clock gettime requires a writable timespec`() {
        NativeArena.ofConfined().use { arena ->
            val clock = NativeArg.LongArg(1) // CLOCK_MONOTONIC
            assertAll(
                {
                    org.junit.jupiter.api.assertDoesNotThrow {
                        RealNativeEngine.raw.syscall(
                            Arch.current()[Syscall.CLOCK_GETTIME].toLong(),
                            clock,
                            NativeArg.MemoryArg(arena.allocate(16)),
                        )
                    }
                },
                {
                    assertThrows<IllegalArgumentException> {
                        RealNativeEngine.raw.syscall(
                            Arch.current()[Syscall.CLOCK_GETTIME].toLong(),
                            clock,
                            NativeArg.MemoryArg(arena.allocate(16).asSlice(0, 15)),
                        )
                    }
                },
            )
        }
    }

    @Test
    fun `legacy pointer ioctl requires known payload size in both dispatch paths`() {
        NativeArena.ofConfined().use { arena ->
            val fd = RealNativeEngine.fileSystem.open(arena.allocateFrom("/dev/null"), OpenFlags.RDONLY).getFdOrThrow("open")
            try {
                val short = arena.allocate(8).asSlice(0, 3)
                assertAll(
                    { assertThrows<IllegalArgumentException> { RealNativeEngine.raw.ioctl(fd, 0x541b, short) } },
                    {
                        assertThrows<IllegalArgumentException> {
                            RealNativeEngine.raw.syscall(Arch.current()[Syscall.IOCTL].toLong(), NativeArg.FdArg(fd), NativeArg.LongArg(0x541b), NativeArg.MemoryArg(short))
                        }
                    },
                    { assertThrows<IllegalArgumentException> { RealNativeEngine.raw.ioctl(fd, 0x54ff, arena.allocate(8)) } },
                )
            } finally {
                RealNativeEngine.fileSystem.close(fd)
            }
        }
    }

    @Test
    fun `raw poll and ppoll bound the managed pollfd array`() {
        NativeArena.ofConfined().use { arena ->
            // Backing allocation keeps the RED run safe even if native code ignores the slice.
            val short = NativeArg.MemoryArg(arena.allocate(16).asSlice(0, 1))
            val ppoll = if (Arch.current().name == "amd64") 271L else 73L
            assertAll(
                {
                    if (Arch.current().name == "amd64") {
                        assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(7, short, NativeArg.LongArg(1), NativeArg.LongArg(0)) }
                    }
                },
                {
                    assertThrows<IllegalArgumentException> {
                        RealNativeEngine.raw.syscall(ppoll, short, NativeArg.LongArg(1), NativeArg.MemoryArg(arena.allocate(16)))
                    }
                },
            )
        }
    }

    @Test
    fun `raw path output syscalls reject counts beyond the managed output`() {
        NativeArena.ofConfined().use { arena ->
            val arch = Arch.current()
            val path = NativeArg.MemoryArg(arena.allocateFrom("/proc/self/exe"))
            val short = NativeArg.MemoryArg(arena.allocate(4096).asSlice(0, 1))
            assertAll(
                {
                    if (arch[Syscall.READLINK] >= 0) assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(arch[Syscall.READLINK].toLong(), path, short, NativeArg.LongArg(2)) }
                },
                {
                    assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(arch[Syscall.READLINKAT].toLong(), NativeArg.LongArg(-100), path, short, NativeArg.LongArg(2)) }
                },
                {
                    assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(arch[Syscall.GETCWD].toLong(), short, NativeArg.LongArg(2)) }
                },
            )
        }
    }

    @Test
    fun `raw counted memory edges reject oversized managed segments`() {
        NativeArena.ofConfined().use { arena ->
            val arch = Arch.current()
            val short = NativeArg.MemoryArg(arena.allocate(32).asSlice(0, 1))
            assertAll(
                { assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(arch[Syscall.PREAD64].toLong(), NativeArg.LongArg(-1), short, NativeArg.LongArg(2)) } },
                { assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(arch[Syscall.PWRITE64].toLong(), NativeArg.LongArg(-1), short, NativeArg.LongArg(2)) } },
                { assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(arch[Syscall.GETRANDOM].toLong(), short, NativeArg.LongArg(2)) } },
                { assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(arch[Syscall.RECVFROM].toLong(), NativeArg.LongArg(-1), short, NativeArg.LongArg(2)) } },
                { assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(arch[Syscall.SENDTO].toLong(), NativeArg.LongArg(-1), short, NativeArg.LongArg(2)) } },
                { assertThrows<IllegalArgumentException> { RealNativeEngine.raw.syscall(arch[Syscall.PROCESS_VM_READV].toLong(), NativeArg.LongArg(-1), short, NativeArg.LongArg(1)) } },
            )
        }
    }

    @ParameterizedTest(name = "validate rejects absent -1L and validates multi-arch schemas on {0}")
    @MethodSource("supportedArches")
    fun `validate covers both architectures and fails closed on absent or unknown schemas`(arch: Arch) {
        NativeArena.ofConfined().use { arena ->
            val buf32 = arena.allocate(32)
            val short1 = buf32.asSlice(0, 1)
            val sockAddr = arena.allocate(16)
            val len4 = arena.allocate(4).apply { native.set(ValueLayout.JAVA_INT, 0, 16) }
            val lenOver = arena.allocate(4).apply { native.set(ValueLayout.JAVA_INT, 0, 17) }
            val pairOut = arena.allocate(8)
            val msgHdr = arena.allocate(Layouts.MSGHDR.byteSize())
            val perfDefault = arena.allocate(64)
            val perfBig = arena.allocate(64).apply { native.set(ValueLayout.JAVA_INT, 4, 128) }
            val pathBeneath = arena.allocate(Layouts.LANDLOCK_PATH_BENEATH_ATTR.byteSize())
            val netPort = arena.allocate(Layouts.LANDLOCK_NET_PORT_ATTR_SIZE)
            val sockFprog = arena.allocate(Layouts.SOCK_FPROG.byteSize())
            val avail = arena.allocate(4)
            val notifSizes = arena.allocate(6)

            assertAll(
                { assertThrows<IllegalArgumentException> { RawNativeTransfer.validate(-1L, arrayOf(NativeArg.MemoryArg(buf32)), arch) } },
                {
                    assertDoesNotThrow {
                        RawNativeTransfer.validate(arch[Syscall.SOCKETPAIR].toLong(), arrayOf(NativeArg.LongArg(1), NativeArg.LongArg(1), NativeArg.LongArg(0), NativeArg.MemoryArg(pairOut)), arch)
                    }
                },
                {
                    assertThrows<IllegalArgumentException> {
                        RawNativeTransfer.validate(arch[Syscall.SOCKETPAIR].toLong(), arrayOf(NativeArg.LongArg(1), NativeArg.LongArg(1), NativeArg.LongArg(0), NativeArg.MemoryArg(short1)), arch)
                    }
                },
                {
                    val recvmsgNr = if (arch == Arch.AMD64) 47L else 212L
                    assertDoesNotThrow { RawNativeTransfer.validate(recvmsgNr, arrayOf(NativeArg.LongArg(-1), NativeArg.MemoryArg(msgHdr)), arch) }
                    assertThrows<IllegalArgumentException> { RawNativeTransfer.validate(recvmsgNr, arrayOf(NativeArg.LongArg(-1), NativeArg.MemoryArg(short1)), arch) }
                },
                { assertDoesNotThrow { RawNativeTransfer.validate(arch[Syscall.PERF_EVENT_OPEN].toLong(), arrayOf(NativeArg.MemoryArg(perfDefault)), arch) } },
                { assertThrows<IllegalArgumentException> { RawNativeTransfer.validate(arch[Syscall.PERF_EVENT_OPEN].toLong(), arrayOf(NativeArg.MemoryArg(perfBig)), arch) } },
                {
                    assertDoesNotThrow {
                        RawNativeTransfer.validate(NativeConstants.LANDLOCK_ADD_RULE_NR, arrayOf(NativeArg.LongArg(0), NativeArg.LongArg(1), NativeArg.MemoryArg(pathBeneath)), arch)
                    }
                    assertDoesNotThrow {
                        RawNativeTransfer.validate(NativeConstants.LANDLOCK_ADD_RULE_NR, arrayOf(NativeArg.LongArg(0), NativeArg.LongArg(2), NativeArg.MemoryArg(netPort)), arch)
                    }
                    assertThrows<IllegalArgumentException> {
                        RawNativeTransfer.validate(NativeConstants.LANDLOCK_ADD_RULE_NR, arrayOf(NativeArg.LongArg(0), NativeArg.LongArg(99), NativeArg.MemoryArg(netPort)), arch)
                    }
                },
                {
                    assertDoesNotThrow {
                        RawNativeTransfer.validate(arch.seccompSyscallNumber.toLong(), arrayOf(NativeArg.LongArg(1), NativeArg.LongArg(0), NativeArg.MemoryArg(sockFprog)), arch)
                    }
                    assertDoesNotThrow {
                        RawNativeTransfer.validate(arch.seccompSyscallNumber.toLong(), arrayOf(NativeArg.LongArg(2), NativeArg.LongArg(0), NativeArg.MemoryArg(avail)), arch)
                    }
                    assertDoesNotThrow {
                        RawNativeTransfer.validate(arch.seccompSyscallNumber.toLong(), arrayOf(NativeArg.LongArg(3), NativeArg.LongArg(0), NativeArg.MemoryArg(notifSizes)), arch)
                    }
                    assertThrows<IllegalArgumentException> {
                        RawNativeTransfer.validate(arch.seccompSyscallNumber.toLong(), arrayOf(NativeArg.LongArg(99), NativeArg.LongArg(0), NativeArg.MemoryArg(notifSizes)), arch)
                    }
                },
                {
                    assertDoesNotThrow {
                        RawNativeTransfer.validate(
                            arch[Syscall.RECVFROM].toLong(),
                            arrayOf(NativeArg.LongArg(-1), NativeArg.MemoryArg(buf32), NativeArg.LongArg(16), NativeArg.LongArg(0), NativeArg.MemoryArg(sockAddr), NativeArg.MemoryArg(len4)),
                            arch,
                        )
                    }
                    assertThrows<IllegalArgumentException> {
                        RawNativeTransfer.validate(
                            arch[Syscall.RECVFROM].toLong(),
                            arrayOf(NativeArg.LongArg(-1), NativeArg.MemoryArg(buf32), NativeArg.LongArg(16), NativeArg.LongArg(0), NativeArg.MemoryArg(sockAddr), NativeArg.MemoryArg(lenOver)),
                            arch,
                        )
                    }
                },
                {
                    assertDoesNotThrow {
                        RawNativeTransfer.validate(
                            arch[Syscall.SENDTO].toLong(),
                            arrayOf(NativeArg.LongArg(-1), NativeArg.MemoryArg(buf32), NativeArg.LongArg(8), NativeArg.LongArg(0), NativeArg.MemoryArg(sockAddr), NativeArg.LongArg(16)),
                            arch,
                        )
                    }
                    assertThrows<IllegalArgumentException> {
                        RawNativeTransfer.validate(
                            arch[Syscall.SENDTO].toLong(),
                            arrayOf(NativeArg.LongArg(-1), NativeArg.MemoryArg(buf32), NativeArg.LongArg(8), NativeArg.LongArg(0), NativeArg.MemoryArg(sockAddr), NativeArg.LongArg(17)),
                            arch,
                        )
                    }
                },
                {
                    val ppollNr = if (arch == Arch.AMD64) 271L else 73L
                    assertThrows<IllegalArgumentException> {
                        RawNativeTransfer.validate(ppollNr, arrayOf(NativeArg.MemoryArg(short1), NativeArg.LongArg(1), NativeArg.MemoryArg(buf32)), arch)
                    }
                    if (arch == Arch.AARCH64) {
                        assertThrows<IllegalArgumentException> {
                            RawNativeTransfer.validate(7L, arrayOf(NativeArg.MemoryArg(buf32), NativeArg.LongArg(1), NativeArg.LongArg(0)), arch)
                        }
                    }
                },
            )
        }
    }

    @Test
    fun `validate accepts supported sealed Arch entries`() {
        assertEquals(listOf(Arch.AMD64, Arch.AARCH64), Arch.entries)
        NativeArena.ofConfined().use { arena ->
            for (arch in Arch.entries) {
                RawNativeTransfer.validate(arch[Syscall.READ].toLong(), arrayOf(NativeArg.LongArg(0), NativeArg.MemoryArg(arena.allocate(8)), NativeArg.LongArg(8)), arch)
            }
        }
    }

    companion object {
        @JvmStatic
        fun supportedArches(): Stream<Arch> = Stream.of(Arch.AMD64, Arch.AARCH64)
    }
}
