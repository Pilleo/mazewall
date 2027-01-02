package dev.mazewall.platform.seccomp

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class UserNotifSharedTest {
    data class SendOutcomeCase(
        val label: String,
        val eintrCountBeforeSuccess: Int?,
        val fixedErrno: Int?,
        val expectedOutcome: UserNotifReplyResult,
        val expectedAttempts: Int?,
    ) {
        override fun toString(): String = label
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("sendOutcomeCases")
    fun `send handles EINTR retries and kernel reply outcomes`(case: SendOutcomeCase) {
        NativeArena.ofConfined().use { arena ->
            var attempts = 0
            val engine = MockNativeEngine().apply {
                when {
                    case.eintrCountBeforeSuccess != null -> {
                        onIoctl = { _, _, _ ->
                            attempts++
                            if (attempts <= case.eintrCountBeforeSuccess) {
                                LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                    }
                    case.fixedErrno != null -> {
                        ioctlResult = LinuxNative.SyscallResult.Error(case.fixedErrno, -1L)
                    }
                }
            }

            val outcome = UserNotifReply.send(
                engine.raw,
                TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(17),
                arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
            )

            assertEquals(case.expectedOutcome, outcome)
            case.expectedAttempts?.let { assertEquals(it, attempts) }
        }
    }

    @Test
    fun `encodeContinue writes CONTINUE flag and zero error`() {
        NativeArena.ofConfined().use { arena ->
            val resp = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
            UserNotifReply.encodeContinue(resp, id = 42L)
            assertEquals(42L, resp.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET))
            assertEquals(0L, resp.readLong(Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET))
            assertEquals(0, resp.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
            assertEquals(
                NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt(),
                resp.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET),
            )
        }
    }

    @Test
    fun `encodeError writes negated errno`() {
        NativeArena.ofConfined().use { arena ->
            val resp = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
            UserNotifReply.encodeError(resp, id = 7L, errorNr = NativeConstants.EPERM)
            assertEquals(7L, resp.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET))
            assertEquals(-1L, resp.readLong(Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET))
            assertEquals(-NativeConstants.EPERM, resp.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
            assertEquals(0, resp.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET))
        }
    }

    @Test
    fun `encodeError rejects non-positive errno and all encoders reject undersized buffers`() {
        NativeArena.ofConfined().use { arena ->
            val resp = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
                UserNotifReply.encodeError(resp, id = 1L, errorNr = 0)
            }
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
                UserNotifReply.encodeError(resp, id = 1L, errorNr = -NativeConstants.EPERM)
            }
            val tiny = arena.allocate(Layouts.SECCOMP_NOTIF_RESP_SIZE - 1L)
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
                UserNotifReply.encodeContinue(tiny, id = 1L)
            }
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
                UserNotifReply.encodeError(tiny, id = 1L, errorNr = NativeConstants.EPERM)
            }
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
                UserNotifReply.encodeSuccess(tiny, id = 1L, `val` = 0L)
            }
        }
    }

    @Test
    fun `encodeSuccess writes value and zeroes error and flags`() {
        NativeArena.ofConfined().use { arena ->
            val resp = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
            UserNotifReply.encodeSuccess(resp, id = 9L, `val` = 42L)
            assertEquals(9L, resp.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET))
            assertEquals(42L, resp.readLong(Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET))
            assertEquals(0, resp.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
            assertEquals(0, resp.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET))
        }
    }

    @Test
    fun `read parses id pid arch nr and six args`() {
        NativeArena.ofConfined().use { arena ->
            val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
            notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 99L)
            notif.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 1234)
            notif.writeInt(Layouts.SECCOMP_NOTIF_ARCH_OFFSET, -1073741762)
            notif.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 257)
            for (i in 0 until 6) {
                notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + i * 8L, (i + 1).toLong())
            }
            val parsed = SeccompNotifications.read(notif)
            assertEquals(99L, parsed.id)
            assertEquals(1234, parsed.pid)
            assertEquals(-1073741762, parsed.arch)
            assertEquals(257, parsed.nr)
            assertArrayEquals(longArrayOf(1, 2, 3, 4, 5, 6), parsed.args)
        }
    }

    companion object {
        @JvmStatic
        fun sendOutcomeCases(): Stream<SendOutcomeCase> =
            Stream.of(
            SendOutcomeCase(
                label = "persistent EINTR exhausts the reply budget",
                eintrCountBeforeSuccess = 99,
                fixedErrno = null,
                expectedOutcome = UserNotifReplyResult.Failed(NativeConstants.EINTR, UserNotifReplyResult.Operation.SEND),
                expectedAttempts = 8,
            ),
            SendOutcomeCase(
                label = "send retries EINTR before reporting a sent reply",
                eintrCountBeforeSuccess = 1,
                fixedErrno = null,
                expectedOutcome = UserNotifReplyResult.Sent,
                expectedAttempts = 2,
            ),
            SendOutcomeCase(
                label = "send classifies an expired notification without treating it as sent",
                eintrCountBeforeSuccess = null,
                fixedErrno = NativeConstants.ENOENT,
                expectedOutcome = UserNotifReplyResult.NotificationGone,
                expectedAttempts = null,
            ),
            SendOutcomeCase(
                label = "send classifies a hard kernel failure",
                eintrCountBeforeSuccess = null,
                fixedErrno = NativeConstants.EPERM,
                expectedOutcome = UserNotifReplyResult.Failed(NativeConstants.EPERM, UserNotifReplyResult.Operation.SEND),
                expectedAttempts = null,
            ),
        )
    }
}
