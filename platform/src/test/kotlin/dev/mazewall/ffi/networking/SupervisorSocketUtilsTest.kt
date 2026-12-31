package dev.mazewall.ffi.networking

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeNetworking
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.CmsghdrSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.MsghdrSegment
import dev.mazewall.ffi.memory.native
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.testing.awaitCondition
import dev.mazewall.testing.awaitOrFail
import dev.mazewall.testing.getOrFail
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.stream.Stream

internal class SupervisorSocketUtilsTest {
    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
    }

    @Test
    fun `test setupSockAddrUn`() {
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            val path = "/tmp/test.sock"
            val sockaddr = SupervisorSocketUtils.setupSockAddrUn(arena, path)

            assertEquals(SupervisorSocketUtils.AF_UNIX.toShort(), sockaddr.getSunFamily())

            val pathSegment = sockaddr.getSunPath()
            val storedPath = pathSegment.getString(0, StandardCharsets.UTF_8)
            assertEquals(path, storedPath)
        }
    }

    @Test
    fun `test setupSockAddrUn with path of maximum allowed length`() {
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            val path = "a".repeat(107)
            val sockaddr = SupervisorSocketUtils.setupSockAddrUn(arena, path)

            assertEquals(SupervisorSocketUtils.AF_UNIX.toShort(), sockaddr.getSunFamily())

            val pathSegment = sockaddr.getSunPath()
            val storedPath = pathSegment.getString(0, StandardCharsets.UTF_8)
            assertEquals(path, storedPath)
        }
    }

    @Test
    fun `test setupSockAddrUn with path too long throws IllegalArgumentException`() {
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            val path108 = "a".repeat(108)
            val exception108 = assertThrows<IllegalArgumentException> {
                SupervisorSocketUtils.setupSockAddrUn(arena, path108)
            }
            assertEquals("Socket path too long: $path108 (length: 108, max: 107)", exception108.message)

            val path109 = "a".repeat(109)
            val exception109 = assertThrows<IllegalArgumentException> {
                SupervisorSocketUtils.setupSockAddrUn(arena, path109)
            }
            assertEquals("Socket path too long: $path109 (length: 109, max: 107)", exception109.message)
        }
    }

    @Test
    fun `typed descriptor send passes the original socket token to native transport`() {
        val socket = TestFileDescriptors.adopt(70_414, FileDescriptorRole.UnixSocket)
        val payload = TestFileDescriptors.adopt(70_415, FileDescriptorRole.Generic)
        val networking = object : MockNativeNetworking() {
            override fun sendmsg(
                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                msg: ManagedSegment,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                assertSame(socket, sockfd)
                val control = MsghdrSegment(msg.native).getMsgControl().reinterpret(SupervisorSocketUtils.MSG_CONTROL_BUF_SIZE)
                assertEquals(payload.value, CmsghdrSegment(control).getDataFd())
                return LinuxNative.SyscallResult.Success(1L)
            }
        }
        val manager = RealSocketManager.capture(MockNativeEngine(networking = networking))
        try {
            assertTrue(manager.sendDescriptor(socket, payload))
        } finally {
            manager.close(payload)
            manager.close(socket)
        }
    }

    @Test
    fun `typed descriptor send checks both tokens on every attempt`() {
        for (retirePayload in listOf(false, true)) {
            val socket = TestFileDescriptors.adopt(70_416, FileDescriptorRole.UnixSocket)
            val payload = TestFileDescriptors.adopt(70_417, FileDescriptorRole.Generic)
            val retired = if (retirePayload) payload else socket
            var attempts = 0
            val networking = object : MockNativeNetworking() {
                override fun sendmsg(
                    sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    msg: ManagedSegment,
                    flags: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    attempts++
                    return LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                }
            }
            val manager = RealSocketManager.capture(MockNativeEngine(networking = networking))
            try {
                var readinessChecks = 0
                val sent = SupervisorSocketUtils.sendDescriptor(socket, payload, networking) {
                    if (++readinessChecks == 2) manager.close(retired)
                }
                assertFalse(sent)
                assertEquals(1, attempts)

                assertFalse(manager.sendDescriptor(socket, payload))
                assertEquals(1, attempts)
            } finally {
                if (payload.isLiveForIo()) manager.close(payload)
                if (socket.isLiveForIo()) manager.close(socket)
            }
        }
    }

    @Test
    fun `close waits for the typed descriptor send attempt`() {
        val socket = TestFileDescriptors.adopt(70_418, FileDescriptorRole.UnixSocket)
        val payload = TestFileDescriptors.adopt(70_419, FileDescriptorRole.Generic)
        val enteredSend = CountDownLatch(1)
        val releaseSend = CountDownLatch(1)
        val networking = object : MockNativeNetworking() {
            override fun sendmsg(
                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                msg: ManagedSegment,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                enteredSend.countDown()
                releaseSend.awaitOrFail("send release")
                assertTrue(payload.isLiveForIo())
                return LinuxNative.SyscallResult.Success(1L)
            }
        }
        val manager = RealSocketManager.capture(MockNativeEngine(networking = networking))
        val sending = FutureTask { manager.sendDescriptor(socket, payload) }
        val closing = FutureTask { manager.close(payload) }
        Thread.ofPlatform().start(sending)
        try {
            enteredSend.awaitOrFail("native send entry")
            val closer = Thread.ofPlatform().start(closing)
            awaitCondition(description = "close blocked by the send attempt") {
                closer.state == Thread.State.BLOCKED || closing.isDone
            }
            assertFalse(closing.isDone)
            releaseSend.countDown()
            assertTrue(sending.getOrFail("typed send result"))
            closing.getOrFail("payload close")
            assertFalse(payload.isLiveForIo())
        } finally {
            releaseSend.countDown()
            manager.close(socket)
            if (payload.isLiveForIo()) manager.close(payload)
        }
    }

    enum class DescriptorTransferOp {
        SEND,
        RECV,
    }

    data class DescriptorTransferCase(
        val label: String,
        val op: DescriptorTransferOp,
        val eintrCount: Int,
        val failOnNonEintr: Boolean,
        val expectedAttempts: Int,
    ) {
        override fun toString(): String = label
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("descriptorTransferCases")
    fun `descriptor transfer handles EINTR retry and non-EINTR error`(case: DescriptorTransferCase) {
        var callCount = 0
        val mockNetworking = object : MockNativeNetworking() {
            override fun sendmsg(
                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                msg: ManagedSegment,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                callCount++
                return when {
                    case.failOnNonEintr -> LinuxNative.SyscallResult.Error(13, -1L)
                    callCount <= case.eintrCount -> LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                    else -> LinuxNative.SyscallResult.Success(1L)
                }
            }

            override fun recvmsg(
                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                msg: ManagedSegment,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                callCount++
                if (case.failOnNonEintr) {
                    return LinuxNative.SyscallResult.Error(13, -1L)
                }
                if (callCount <= case.eintrCount) {
                    return LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                }
                val rawMsgSegment = msg.native
                val msghdr = MsghdrSegment(rawMsgSegment)
                val controlSegment = msghdr.getMsgControl().reinterpret(SupervisorSocketUtils.MSG_CONTROL_BUF_SIZE)
                val cmsghdr = CmsghdrSegment(controlSegment)
                cmsghdr.setCmsgLen(SupervisorSocketUtils.CMSG_RIGHTS_LEN)
                cmsghdr.setCmsgLevel(SupervisorSocketUtils.SOL_SOCKET)
                cmsghdr.setCmsgType(SupervisorSocketUtils.SCM_RIGHTS)
                cmsghdr.setDataFd(42)
                return LinuxNative.SyscallResult.Success(1L)
            }
        }

        val mockEngine = object : MockNativeEngine(networking = mockNetworking) {}
        LinuxNative.setEngine(mockEngine)

        when (case.op) {
            DescriptorTransferOp.SEND -> {
                val success = SupervisorSocketUtils.sendDescriptor(10, 11)
                assertEquals(!case.failOnNonEintr, success)
            }
            DescriptorTransferOp.RECV -> {
                val socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
                val result = SupervisorSocketUtils.recvDescriptor(socketFd)
                try {
                    if (case.failOnNonEintr) {
                        assertNull(result)
                    } else {
                        assertEquals(42, result?.value)
                    }
                } finally {
                    result?.close(mockEngine.fileSystem)
                }
            }
        }
        assertEquals(case.expectedAttempts, callCount)
    }

    @Test
    fun `recvDescriptor uses the supplied native runtime`() {
        var receiveCalls = 0
        val suppliedRuntime = MockNativeEngine(
            networking = object : MockNativeNetworking() {
                override fun recvmsg(
                    sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    msg: ManagedSegment,
                    flags: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    receiveCalls++
                    return LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.EACCES, -1L)
                }
            },
        )
        val result =
            SupervisorSocketUtils.recvDescriptor(
                TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10),
                FileDescriptorRole.SeccompNotif,
                suppliedRuntime,
                null,
            )

        assertNull(result)
        assertEquals(1, receiveCalls)
    }

    @Test
    fun `recvDescriptor returns null after a successful message without SCM_RIGHTS`() {
        var callCount = 0
        val mockNetworking = object : MockNativeNetworking() {
            override fun recvmsg(
                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                msg: ManagedSegment,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                callCount++
                return LinuxNative.SyscallResult.Success(1L)
            }
        }

        LinuxNative.setEngine(object : MockNativeEngine(networking = mockNetworking) {})

        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        assertNull(SupervisorSocketUtils.recvDescriptor(socketFd))
        assertEquals(1, callCount)
    }

    @Test
    fun `connectWithRetry specifies SOCK_CLOEXEC`() {
        var socketTypeArg = 0
        val mockNetworking = object : MockNativeNetworking() {
            override fun socket(
                domain: Int,
                type: Int,
                protocol: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                socketTypeArg = type
                return LinuxNative.SyscallResult.Error(111, -1L) // Fail immediately to stop retries
            }
        }

        val mockEngine = object : MockNativeEngine(networking = mockNetworking) {}
        LinuxNative.setEngine(mockEngine)

        assertThrows<IllegalStateException> {
            SupervisorSocketUtils.connectDescriptorWithRetry("/tmp/test_nonexistent.sock", maxRetries = 1)
        }

        val expectedType = SupervisorSocketUtils.SOCK_STREAM or dev.mazewall.ffi.NativeConstants.SOCK_CLOEXEC
        assertEquals(expectedType, socketTypeArg)
    }

    @Test
    fun `connectDescriptorWithRetry uses the supplied native runtime`() {
        var socketCalls = 0
        val suppliedRuntime = MockNativeEngine(
            networking = object : MockNativeNetworking() {
                override fun socket(
                    domain: Int,
                    type: Int,
                    protocol: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    socketCalls++
                    return LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.EACCES, -1L)
                }
            },
        )
        assertThrows<IllegalStateException> {
            SupervisorSocketUtils.connectDescriptorWithRetry("/tmp/test.sock", suppliedRuntime, 1, 0L)
        }
        assertEquals(1, socketCalls)
    }

    @Test
    fun `RealSocketManager createUnixServer specifies SOCK_CLOEXEC`() {
        var socketTypeArg = 0
        val mockNetworking = object : MockNativeNetworking() {
            override fun socket(
                domain: Int,
                type: Int,
                protocol: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                socketTypeArg = type
                return LinuxNative.SyscallResult.Error(111, -1L) // Fail to prevent actual bind/listen
            }
        }

        val mockEngine = object : MockNativeEngine(networking = mockNetworking) {}
        LinuxNative.setEngine(mockEngine)

        assertThrows<dev.mazewall.platform.engine.NativeSyscallException> {
            dev.mazewall.platform.socket.RealSocketManager
                .createUnixServer("/tmp/test_server.sock")
        }

        val expectedType = SupervisorSocketUtils.SOCK_STREAM or dev.mazewall.ffi.NativeConstants.SOCK_CLOEXEC
        assertEquals(expectedType, socketTypeArg)
    }

    @Test
    fun `UnixServerSocket uses the supplied native runtime`() {
        val suppliedRuntime = MockNativeEngine(
            networking = object : MockNativeNetworking() {
                override fun socket(
                    domain: Int,
                    type: Int,
                    protocol: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(123L).testAcquisition()

                override fun bind(
                    sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    addr: ManagedSegment,
                    addrlen: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

                override fun listen(
                    sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    backlog: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)
            },
        )
        val socket = UnixServerSocket.open("/tmp/test.sock", suppliedRuntime)

        assertEquals(123, socket.value)
    }

    @Test
    fun `RealSocketManager accept calls accept4 with SOCK_CLOEXEC`() {
        var accept4Flags = 0
        val mockNetworking = object : MockNativeNetworking() {
            override fun accept4(
                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                addr: ManagedSegment,
                addrlen: ManagedSegment,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                accept4Flags = flags
                return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(99L).testAcquisition()
            }
        }

        val mockEngine = object : MockNativeEngine(networking = mockNetworking) {}
        LinuxNative.setEngine(mockEngine)

        val serverFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val clientFd = dev.mazewall.platform.socket.RealSocketManager
            .accept(serverFd)

        assertEquals(99, clientFd.value)
        assertEquals(dev.mazewall.ffi.NativeConstants.SOCK_CLOEXEC, accept4Flags)
    }

    @Test
    fun `rejectUnexpectedAncillary and validateReceivedDescriptor close all FDs across multi-cmsghdr headers`() {
        val closedOnReject = ArrayList<Int>()
        val fileSystemReject =
            object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closedOnReject.add(fd.value)
                    return LinuxNative.SyscallResult.Success(0L)
                }
            }
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { nativeArena ->
            val arena = nativeArena.arena
            val credLen = 28L
            val rightsOffset = CmsghdrSegment.align8(credLen) // 32L
            val rightsLen = CmsghdrSegment.cmsgLen(2) // 24L
            val totalControlLen = rightsOffset + rightsLen // 56L
            val controlBuf = arena.allocate(totalControlLen)
            controlBuf.fill(0)

            // First cmsghdr: non-rights header (e.g., SCM_CREDENTIALS = 2)
            CmsghdrSegment(controlBuf).apply {
                setCmsgLen(credLen)
                setCmsgLevel(SupervisorSocketUtils.SOL_SOCKET)
                setCmsgType(2)
            }
            // Second cmsghdr: SCM_RIGHTS carrying two descriptors
            CmsghdrSegment(controlBuf.asSlice(rightsOffset)).apply {
                setCmsgLen(rightsLen)
                setCmsgLevel(SupervisorSocketUtils.SOL_SOCKET)
                setCmsgType(NativeConstants.SCM_RIGHTS)
                setDataFd(0, 701)
                setDataFd(1, 702)
            }

            val msg =
                MsghdrSegment(arena.allocate(dev.mazewall.ffi.Layouts.MSGHDR)).apply {
                    setMsgControl(controlBuf)
                    setMsgControllen(totalControlLen)
                    setMsgFlags(0)
                }

            assertThrows<java.io.IOException> {
                SupervisorSocketUtils.rejectUnexpectedAncillary(msg, controlBuf, fileSystemReject)
            }
            assertEquals(listOf(701, 702), closedOnReject)

            closedOnReject.clear()
            val validated =
                SupervisorSocketUtils.validateReceivedDescriptor(
                    bytesReceived = 1L,
                    message = msg,
                    control = controlBuf,
                    role = FileDescriptorRole.Generic,
                    fileSystem = fileSystemReject,
                )
            assertNull(validated)
            assertEquals(listOf(701, 702), closedOnReject)
        }
    }

    companion object {
        @JvmStatic
        fun descriptorTransferCases(): Stream<DescriptorTransferCase> =
            Stream.of(
            DescriptorTransferCase(
                label = "sendDescriptor retries on EINTR and eventually succeeds",
                op = DescriptorTransferOp.SEND,
                eintrCount = 2,
                failOnNonEintr = false,
                expectedAttempts = 3,
            ),
            DescriptorTransferCase(
                label = "sendDescriptor returns false on non-EINTR error",
                op = DescriptorTransferOp.SEND,
                eintrCount = 0,
                failOnNonEintr = true,
                expectedAttempts = 1,
            ),
            DescriptorTransferCase(
                label = "recvDescriptor retries on EINTR and eventually succeeds",
                op = DescriptorTransferOp.RECV,
                eintrCount = 2,
                failOnNonEintr = false,
                expectedAttempts = 3,
            ),
            DescriptorTransferCase(
                label = "recvDescriptor returns null on non-EINTR error",
                op = DescriptorTransferOp.RECV,
                eintrCount = 0,
                failOnNonEintr = true,
                expectedAttempts = 1,
            ),
        )
    }
}
