package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class LinuxNativeTest : BaseIntegrationTest() {
    @Test
    fun testPrctlGetSeccomp() {
        val result =
        LinuxNative.process.prctl(
            dev.mazewall.platform.syscall.PrctlCommand.GetSeccomp,
        )

        // Usually returns 0 or 2, unless error
        assertTrue(result is LinuxNative.SyscallResult.Success && result.value >= 0)
    }

    @Test
    fun testBpfInstructionJmpBoundsValidation() {
        assertFailsWith<IllegalArgumentException> {
            BpfInstruction.Jmp(BpfInstruction.Comparison.EQUAL, 256.toShort(), 0.toShort(), 0)
        }
        assertFailsWith<IllegalArgumentException> {
            BpfInstruction.Jmp(BpfInstruction.Comparison.EQUAL, (-1).toShort(), 0.toShort(), 0)
        }
        assertFailsWith<IllegalArgumentException> {
            BpfInstruction.Jmp(BpfInstruction.Comparison.EQUAL, 0.toShort(), 256.toShort(), 0)
        }
        // Valid bounds should not throw
        BpfInstruction.Jmp(BpfInstruction.Comparison.EQUAL, 0.toShort(), 255.toShort(), 0)
    }

    @Test
    fun testBasicSyscalls() {
        nativeScope {
            // test open/close/read/write on a temp file
            val tempFile =
                java.nio.file.Files
                    .createTempFile("native-test", ".txt")
            try {
                val path = allocateFrom(tempFile.toString())

                val openResult =
                    LinuxNative.fileSystem.open(
                        path,
                        dev.mazewall.platform.lifecycle
                            .OpenFlags(0),
                    ) // O_RDONLY

                val fd = openResult.getFdOrThrow("open")

                val buffer = allocate(1024)
                val readResult =
                    LinuxNative.memory.read(fd, buffer, 1024)

                assertTrue(readResult is LinuxNative.SyscallResult.Success)

                val closeResult = LinuxNative.fileSystem.close(fd)
                assertTrue(closeResult is LinuxNative.SyscallResult.Success)
            } finally {
                java.nio.file.Files
                    .deleteIfExists(tempFile)
            }
        }
    }

    @Test
    fun testLayoutAccessors() {
        val layouts =
            listOf(
                Layouts.ERRNO,
                Layouts.SOCK_FILTER,
                Layouts.SOCK_FPROG,
                Layouts.IOVEC,
                Layouts.MSGHDR,
                Layouts.CMSGHDR,
                Layouts.SOCKADDR_UN,
                Layouts.SECCOMP_DATA,
                Layouts.SECCOMP_NOTIF,
                Layouts.SECCOMP_NOTIF_RESP,
                Layouts.LANDLOCK_RULESET_ATTR,
                Layouts.LANDLOCK_PATH_BENEATH_ATTR,
            )
        layouts.forEach { layout ->
            assertTrue(layout.byteSize() > 0, "Expected positive byteSize for $layout")
            assertTrue(layout.byteAlignment() > 0, "Expected positive byteAlignment for $layout")
        }
    }

    @Test
    fun testSocketSyscalls() {
        val socketResult = LinuxNative.networking.socket(2, 1, 0) // AF_INET, SOCK_STREAM
        assertTrue(socketResult is LinuxNative.SyscallResult.Success, "Expected socket() to succeed, got $socketResult")
        val fd = socketResult.asFd()
        try {
            nativeScope {
                val addr = allocate(16) // struct sockaddr_in
                addr.writeShort(0, 2.toShort()) // AF_INET
                val bindResult = LinuxNative.networking.bind(fd, addr, 16)
                assertTrue(bindResult is LinuxNative.SyscallResult.Success, "Expected bind() to succeed, got $bindResult")
            }
            val listenResult = LinuxNative.networking.listen(fd, 5)
            assertTrue(listenResult is LinuxNative.SyscallResult.Success, "Expected listen() to succeed, got $listenResult")
        } finally {
            val closeResult = LinuxNative.fileSystem.close(fd)
            assertTrue(closeResult is LinuxNative.SyscallResult.Success, "Expected close() to succeed, got $closeResult")
        }
    }

    @Test
    fun testSocketpair() =
        nativeScope {
            val fds = allocate(8)
            val result = LinuxNative.networking.socketpair(1, 1, 0, fds) // AF_UNIX, SOCK_STREAM
            assertTrue(result is LinuxNative.SyscallResult.Success, "Expected socketpair() to succeed, got $result")
            val fd0 = fds.readInt(0)
            val fd1 = fds.readInt(4)
            try {
                assertTrue(fd0 >= 0 && fd1 >= 0 && fd0 != fd1, "Expected two distinct valid descriptors, got $fd0 and $fd1")
            } finally {
                val close0 = LinuxNative.fileSystem.close(TestFileDescriptors.replace<FileDescriptorRole.Generic>(fd0))
                val close1 = LinuxNative.fileSystem.close(TestFileDescriptors.replace<FileDescriptorRole.Generic>(fd1))
                assertTrue(close0 is LinuxNative.SyscallResult.Success, "Expected close(fd0) to succeed, got $close0")
                assertTrue(close1 is LinuxNative.SyscallResult.Success, "Expected close(fd1) to succeed, got $close1")
            }
        }

    @Test
    fun testProcessVmReadv() =
        nativeScope {
            // Try reading from our own memory
            val localBuf = allocate(10)
            localBuf.writeByte(0, 123)

            val remoteIovec = IovecSegment.of(allocate(Layouts.IOVEC))
            remoteIovec.setIovBase(localBuf.unwrap)
            remoteIovec.setIovLen(10L)

            val localIovec = IovecSegment.of(allocate(Layouts.IOVEC))
            val destBuf = allocate(10)
            localIovec.setIovBase(destBuf.unwrap)
            localIovec.setIovLen(10L)

            val localIovecManaged = localIovec.managed
            val remoteIovecManaged = remoteIovec.managed

            val result =
                LinuxNative.memory.processVmReadv(
                    dev.mazewall.platform.lifecycle
                        .Pid(ProcessHandle.current().pid().toInt()),
                    localIovecManaged,
                    1,
                    remoteIovecManaged,
                    1,
                    0, // flags
                )
            assertTrue(
                (result is LinuxNative.SyscallResult.Success && result.value == 10L && destBuf.readByte(0) == 123.toByte()) ||
                    (result is LinuxNative.SyscallResult.Error && result.errno == NativeConstants.EPERM),
                "Expected self process_vm_readv to copy 10 bytes or fail with EPERM, got $result",
            )
        }

    @Test
    fun testFcntl() {
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            val tempFile =
                java.nio.file.Files
                    .createTempFile("fcntl-test", ".txt")
            val path = arena.allocateFrom(tempFile.toString())
            val openResult =
            LinuxNative.fileSystem.open(
                path,
                dev.mazewall.platform.lifecycle
                .OpenFlags(0),
            )

            val fd = openResult.getFdOrThrow("open")

            val flags =
            LinuxNative.raw.fcntl(fd, 3, 0) // F_GETFL

            assertTrue(flags is LinuxNative.SyscallResult.Success)

            LinuxNative.fileSystem.close(fd)
            tempFile.toFile().delete()
        }
    }

    @Test
    fun testReadlink() =
        nativeScope {
        val path = allocateFrom("/proc/self/exe")
        val buffer = allocate(1024)
        val result =
        LinuxNative.fileSystem.readlink(path, buffer, 1024)

        assertTrue(result is LinuxNative.SyscallResult.Success)
    }

    @Test
    fun testPoll() =
        nativeScope {
        val pollFd = PollFdSegment.of(allocate(Layouts.POLLFD))
        pollFd.setFd(-1) // Invalid FD
        pollFd.setEvents(NativeConstants.POLLIN)
        pollFd.setRevents(0)

        val pollFdManaged = pollFd.managed
        val result =
        LinuxNative.raw.poll(pollFdManaged, 1L, 0) // 0 timeout

        assertTrue(result is LinuxNative.SyscallResult.Success)
    }
}
