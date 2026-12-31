package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.GuardProcessDescriptors
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import kotlin.test.*

@GuardProcessDescriptors
class LinuxNativeDelegationTest {
    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
    }

    @Test
    fun `test LinuxNative engine delegation getters`() {
        assertNotNull(LinuxNative.fileSystem)
        assertNotNull(LinuxNative.networking)
        assertNotNull(LinuxNative.process)
        assertNotNull(LinuxNative.memory)
    }

    @Test
    fun `test LinuxNative syscall4 delegate`() {
        val mock = MockNativeEngine()
        mock.syscallResult = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(444)
        LinuxNative.setEngine(mock)

        val res = LinuxNative.raw.syscall4(
            1,
            dev.mazewall.platform.syscall.NativeArg
            .IntArg(2),
                dev.mazewall.platform.syscall.NativeArg
                .IntArg(3),
                    dev.mazewall.platform.syscall.NativeArg
                    .IntArg(4),
                        dev.mazewall.platform.syscall.NativeArg
                        .IntArg(5),
        )
        assertEquals(444L, res.getOrThrow("test"))
    }

    @Test
    fun `raw syscall delegates null and memory arguments to configured engine`() =
        nativeScope {
        val observed = mutableListOf<dev.mazewall.platform.syscall.NativeArg>()
        val mock = MockNativeEngine().apply {
            onSyscall = { _, a1, a2, _, _, _, _ ->
                observed += a1
                observed += a2
                LinuxNative.SyscallResult.Success(17L)
            }
        }
        LinuxNative.setEngine(mock)

        val segment = allocate(8)
        val result = LinuxNative.raw.syscall(
            123,
            dev.mazewall.platform.syscall.NativeArg.NullArg,
            dev.mazewall.platform.syscall.NativeArg
                .MemoryArg(segment),
            dev.mazewall.platform.syscall.NativeArg
                .IntArg(1),
            dev.mazewall.platform.syscall.NativeArg
                .IntArg(2),
            dev.mazewall.platform.syscall.NativeArg
                .IntArg(3),
            dev.mazewall.platform.syscall.NativeArg
                .IntArg(4),
        )

        assertEquals(17L, result.getOrThrow("delegated syscall"))
        assertEquals(dev.mazewall.platform.syscall.NativeArg.NullArg, observed[0])
        assertEquals(
            dev.mazewall.platform.syscall.NativeArg
            .MemoryArg(segment),
                observed[1],
        )
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `test newSockFProg manual packing`() =
        nativeScope {
        val filters = listOf(
            BpfInstruction.Jmp(BpfInstruction.Comparison.EQUAL, 255, 128, 0x12345678),
            BpfInstruction.Ld(4),
        )
        val program = LinuxNative.memory.newSockFProg(filters)
        assertEquals(2, program.readShort(Layouts.SOCK_FPROG_LEN_OFFSET).toInt())
        assertTrue(program.byteSize() > Layouts.SOCK_FPROG_FILTER_OFFSET)
    }

    @Test
    fun `test missing syscall wrappers in LinuxNative`() =
        nativeScope {
        val mock = MockNativeEngine()
        LinuxNative.setEngine(mock)

        val seg = allocate(8)
        val fd = TestFileDescriptors
            .replace<FileDescriptorRole.Generic>(1)

        mock.networking.acceptResult = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(10)
        assertEquals(10L, LinuxNative.networking.accept(fd, seg, seg).getOrThrow("test"))

        mock.networking.sendmsgResult = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(20)
        assertEquals(20L, LinuxNative.networking.sendmsg(fd, seg, 0).getOrThrow("test"))

        mock.networking.recvmsgResult = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(30)
        assertEquals(30L, LinuxNative.networking.recvmsg(fd, seg, 0).getOrThrow("test"))

        mock.ioctlResult = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(40)
        assertEquals(40L, LinuxNative.raw.ioctl(fd, 2L, seg).getOrThrow("test"))
        assertEquals(40L, LinuxNative.raw.ioctl(fd, 2L, 3L).getOrThrow("test"))

        mock.networking.recvResult = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(50)
        assertEquals(50L, LinuxNative.networking.recv(fd, seg, 8L, 0).getOrThrow("test"))

        assertEquals(1234, LinuxNative.process.gettid().value)
    }
}
