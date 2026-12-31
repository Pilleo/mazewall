package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.readShort
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.kernelhound.internal.testing.JimageFdDiscovery
import dev.mazewall.kernelhound.internal.testing.JimageFdTracker
import dev.mazewall.kernelhound.internal.testing.SupervisorCommand
import dev.mazewall.kernelhound.internal.testing.SupervisorEvent
import dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMode
import dev.mazewall.kernelhound.internal.testing.TestSupervisorProtocol
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.ArrayDeque
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport

class TestSupervisorSessionTest {
    @Test
    fun `holds 2 concurrent notifications, bypasses inspectorTid, discards stale ENOENT, counts futex, enforces deadline, and enters pass-through`() {
        val arch = Arch.current()
        val writeNr = Syscall.WRITE.numberFor(arch)
        val futexNr = Syscall.FUTEX.numberFor(arch)
        val nowNanos = AtomicLong(1_000_000_000L)
        val harness = MockSupervisorHarness(arch, clockNanos = nowNanos::get, initialBypassTids = setOf(900))
        harness.use { h ->
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true), requestId = 1L)
            verifyBypass(h, writeNr)
            verifyConcurrentHolds(h, writeNr)
            verifyStaleCommit(h, writeNr)
            verifyFutexCounting(h, futexNr)
            nowNanos.addAndGet(TimeUnit.MILLISECONDS.toNanos(600))
            h.awaitCondition { h.hasReply(10L) && h.hasReply(11L) }
            verifyPassThrough(h, writeNr)
        }
    }

    @Test
    fun `onEnterPassThrough fires exactly once on EnterPassThrough followed by disconnect and on disconnect alone`() {
        val arch = Arch.current()
        val commandCalls =
            java.util.concurrent.atomic
                .AtomicInteger(0)
        MockSupervisorHarness(arch, onEnterPassThrough = { commandCalls.incrementAndGet() }).use { h ->
            h.sendAndSync(SupervisorCommand.EnterPassThrough, requestId = 10L)
            h.triggerClientHup()
            h.awaitCondition { commandCalls.get() == 1 }
            // Give poll loop a brief cycle to process POLLHUP before asserting single-shot guarantee.
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(25L))
            assertEquals(1, commandCalls.get(), "onEnterPassThrough must fire only once across EnterPassThrough + POLLHUP")
        }

        val disconnectCalls =
            java.util.concurrent.atomic
                .AtomicInteger(0)
        MockSupervisorHarness(arch, onEnterPassThrough = { disconnectCalls.incrementAndGet() }).use { h ->
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true), requestId = 1L)
            h.triggerClientHup()
            h.awaitCondition { disconnectCalls.get() == 1 }
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(25L))
            assertEquals(1, disconnectCalls.get(), "onEnterPassThrough must fire once on client disconnect")
        }
    }

    @Test
    fun `SetMode after EnterPassThrough does not re-enable forwarding`() {
        val arch = Arch.current()
        val writeNr = Syscall.WRITE.numberFor(arch)
        MockSupervisorHarness(arch).use { h ->
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true), requestId = 1L)
            h.sendAndSync(SupervisorCommand.EnterPassThrough, requestId = 2L)
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = true, resetFutexCounts = false), requestId = 3L)
            h.enqueueNotif(FakeNotif(id = 301L, pid = 302, nr = writeNr))
            h.awaitCondition { h.hasReply(301L) }
            assertEquals(NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt(), h.replyFlags(301L))
            assertTrue(!h.hasNotifEvent(301L), "SetMode after EnterPassThrough must never re-arm forwarding")
        }
    }

    @Test
    fun `processes SetMode and QueryFutex without starvation when listenerFd never returns EAGAIN`() {
        val arch = Arch.current()
        val futexNr = Syscall.FUTEX.numberFor(arch)
        val nextId = AtomicLong(1L)
        val harness = MockSupervisorHarness(arch, continuousNotifNr = futexNr, continuousPid = 303, nextNotifId = nextId)
        harness.use { h ->
            h.send(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true))
            h.send(SupervisorCommand.QueryFutex(requestId = 99L, tids = listOf(303)))
            h.awaitCondition(timeoutSec = 3L) { h.hasFutexResponse(99L) }
            assertTrue(h.hasFutexResponse(99L), "QueryFutex starved under continuous listenerFd traffic")
        }
    }

    @Test
    fun `CONTINUE_NO_ACK skips post-read ID_VALID and CommitOk while immediately sending CONTINUE`() {
        val arch = Arch.current()
        val writeNr = Syscall.WRITE.numberFor(arch)
        val harness = MockSupervisorHarness(arch)
        harness.use { h ->
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true), requestId = 1L)
            h.enqueueNotif(FakeNotif(id = 400L, pid = 401, nr = writeNr))
            h.awaitCondition { h.hasNotifEvent(400L) }
            val validCallsBefore = h.idValidCallCount(400L)
            val commitOkBefore = h.commitOkCount()
            h.send(
                SupervisorCommand.ValidateAndCommit(
                    notifId = 400L,
                    decision = dev.mazewall.kernelhound.internal.testing.CommitDecision.CONTINUE_NO_ACK,
                    timeoutMs = 0,
                ),
            )
            h.awaitCondition { h.hasReply(400L) }
            assertEquals(NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt(), h.replyFlags(400L))
            assertEquals(validCallsBefore, h.idValidCallCount(400L), "CONTINUE_NO_ACK must skip post-read NOTIF_ID_VALID")
            assertEquals(commitOkBefore, h.commitOkCount(), "CONTINUE_NO_ACK must not emit CommitOk")
        }
    }

    @Test
    fun `exits cleanly on lone POLLHUP on listenerFd without calling NOTIF_RECV`() {
        val arch = Arch.current()
        val harness = MockSupervisorHarness(arch)
        harness.use { h ->
            h.triggerListenerHup()
            h.awaitExit(timeoutMillis = 3_000L)
            assertEquals(null, h.failureOrNull(), "Lone POLLHUP must exit cleanly without calling NOTIF_RECV")
        }
    }

    @Test
    fun `forwards only ruleMask-interested syscalls during RULE_BARRIER and RULE_CONTENTION`() {
        val arch = Arch.current()
        val writeNr = Syscall.WRITE.numberFor(arch)
        val readNr = Syscall.READ.numberFor(arch)
        val newfstatatNr = Syscall.FSTATAT.numberFor(arch)
        val futexNr = Syscall.FUTEX.numberFor(arch)
        val harness = MockSupervisorHarness(arch)
        harness.use { h ->
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1 shl 2, forwardFutex = false, resetFutexCounts = true), requestId = 1L)
            h.enqueueNotif(FakeNotif(id = 100L, pid = 500, nr = newfstatatNr))
            h.enqueueNotif(FakeNotif(id = 101L, pid = 500, nr = readNr))
            h.enqueueNotif(FakeNotif(id = 102L, pid = 500, nr = writeNr))
            h.awaitCondition { h.hasReply(100L) && h.hasReply(101L) && h.hasNotifEvent(102L) }
            assertTrue(!h.hasNotifEvent(100L) && !h.hasNotifEvent(101L))

            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1 shl 3, forwardFutex = false, resetFutexCounts = true), requestId = 2L)
            h.enqueueNotif(FakeNotif(id = 200L, pid = 600, nr = writeNr))
            h.enqueueNotif(FakeNotif(id = 201L, pid = 600, nr = futexNr))
            h.awaitCondition { h.hasReply(200L) && h.hasReply(201L) }
            assertTrue(!h.hasNotifEvent(200L))
            h.send(SupervisorCommand.QueryFutex(requestId = 3L, tids = listOf(600)))
            h.awaitCondition { h.hasFutexResponse(3L) }
            assertEquals(mapOf(600 to 1L), h.futexCounts(3L))
        }
    }

    @Test
    fun `runLoop releases held and in-flight notifications in finally when driveUntilExit throws on malformed frame`() {
        val arch = Arch.current()
        val writeNr = Syscall.WRITE.numberFor(arch)
        val harness = MockSupervisorHarness(arch)
        harness.use { h ->
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true), requestId = 1L)
            h.enqueueNotif(FakeNotif(id = 700L, pid = 701, nr = writeNr))
            h.awaitCondition { h.hasNotifEvent(700L) }
            h.send(
                SupervisorCommand.ValidateAndCommit(
                    notifId = 700L,
                    decision = dev.mazewall.kernelhound.internal.testing.CommitDecision.HOLD_BARRIER,
                    timeoutMs = 30_000,
                ),
            )
            h.awaitCondition { h.commitOkCount() >= 1 }
            // Leave notif 701 in-flight as well.
            h.enqueueNotif(FakeNotif(id = 701L, pid = 702, nr = writeNr))
            h.awaitCondition { h.hasNotifEvent(701L) }

            // Inject unknown command type (99, length 0) so decodeCommand throws IllegalArgumentException inside driveUntilExit.
            h.sendRawBytes(byteArrayOf(99, 0, 0, 0, 0))
            h.awaitExit()

            assertTrue(h.failureOrNull() is IllegalArgumentException, "Expected IllegalArgumentException, got ${h.failureOrNull()}")
            assertTrue(h.hasReply(700L), "Held notification 700 must be ACKed with CONTINUE in finally")
            assertEquals(NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt(), h.replyFlags(700L))
            assertTrue(h.hasReply(701L), "In-flight notification 701 must be ACKed with CONTINUE in finally")
            assertEquals(NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt(), h.replyFlags(701L))
        }
    }

    @Test
    fun `roundtrips every TestSupervisorProtocol command, event, HELLO, fragmented stream, and rejects malformed bytes`() {
        val helloBytes =
            TestSupervisorProtocol.encodeHello(
                dev.mazewall.kernelhound.internal.testing
                    .TestSupervisorHello(123, 456, 9),
            )
        val decodedHello = TestSupervisorProtocol.decodeHello(helloBytes)
        assertEquals(123, decodedHello.inspectorTid)
        assertEquals(456, decodedHello.samplerTid)
        assertEquals(9, decodedHello.jimageFd)
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeHello(ByteArray(4)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeHello(ByteArray(TestSupervisorProtocol.HELLO_SIZE_BYTES)) }

        val commands =
            listOf(
                SupervisorCommand.SetMode(ruleMask = 7, forwardFutex = true, resetFutexCounts = false),
                SupervisorCommand.RegisterBypassTid(tid = 999, enabled = true),
                SupervisorCommand.ValidateAndCommit(notifId = 55L, decision = dev.mazewall.kernelhound.internal.testing.CommitDecision.HOLD_BARRIER, timeoutMs = 250),
                SupervisorCommand.ReleaseNotifs(longArrayOf(1L, 2L, 3L)),
                SupervisorCommand.QueryFutex(requestId = 9L, tids = listOf(10, 20)),
                SupervisorCommand.EnterPassThrough,
                SupervisorCommand.RevokeJimageFd,
            )
        val decoder = TestSupervisorProtocol.FrameStreamDecoder()
        for (cmd in commands) {
            val encoded = TestSupervisorProtocol.encodeCommand(cmd)
            for (b in encoded) {
                decoder.append(byteArrayOf(b), 1)
            }
            val raw = decoder.nextFrame()!!
            val roundtripped = TestSupervisorProtocol.decodeCommand(raw.type, raw.payload)
            assertEquals(cmd::class, roundtripped::class)
        }
        assertEquals(null, decoder.nextFrame())

        val events =
            listOf(
                SupervisorEvent.Notification(1L, 2, 3, longArrayOf(4L, 5L, 6L, 7L, 8L, 9L)),
                SupervisorEvent.CommitOk(11L),
                SupervisorEvent.CommitStale(12L),
                SupervisorEvent.FutexCounts(13L, mapOf(101 to 3L, 102 to 0L)),
                SupervisorEvent.InspectionExpired(14L, 4242, 42),
            )
        val allEvents = events.flatMap { TestSupervisorProtocol.encodeEvent(it).toList() }.toByteArray()
        val decodedEvents = TestSupervisorProtocol.decodeEventsStream(allEvents)
        assertEquals(5, decodedEvents.size)
        val expiredEvent = decodedEvents[4] as SupervisorEvent.InspectionExpired
        assertEquals(14L, expiredEvent.notifId)
        assertEquals(4242, expiredEvent.pid)
        assertEquals(42, expiredEvent.nr)

        org.junit.jupiter.api.assertThrows<IllegalArgumentException> {
            dev.mazewall.kernelhound.internal.testing.CommitDecision
                .fromWire(99)
        }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeCommand(99, ByteArray(0)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeCommand(TestSupervisorProtocol.CMD_SET_MODE, ByteArray(1)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeCommand(TestSupervisorProtocol.CMD_REGISTER_BYPASS_TID, ByteArray(1)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeCommand(TestSupervisorProtocol.CMD_VALIDATE_AND_COMMIT, ByteArray(1)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeCommand(TestSupervisorProtocol.CMD_RELEASE_NOTIFS, ByteArray(1)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeCommand(TestSupervisorProtocol.CMD_QUERY_FUTEX, ByteArray(1)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeCommand(TestSupervisorProtocol.CMD_ENTER_PASS_THROUGH, ByteArray(1)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeEvent(99, ByteArray(0)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeEvent(TestSupervisorProtocol.EVENT_NOTIF, ByteArray(1)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeEvent(TestSupervisorProtocol.RESP_COMMIT_OK, ByteArray(1)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeEvent(TestSupervisorProtocol.RESP_COMMIT_STALE, ByteArray(1)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeEvent(TestSupervisorProtocol.RESP_INSPECTION_EXPIRED, ByteArray(8)) }
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { TestSupervisorProtocol.decodeEvent(TestSupervisorProtocol.RESP_FUTEX_COUNTS, ByteArray(1)) }
        val badLen = byteArrayOf(TestSupervisorProtocol.EVENT_NOTIF, 0x7F, 0x00, 0x00, 0x00)
        val badDecoder = TestSupervisorProtocol.FrameStreamDecoder()
        badDecoder.append(badLen, badLen.size)
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { badDecoder.nextFrame() }
    }

    @Test
    fun `expiring in-flight non-futex notification emits InspectionExpired with pid and nr and sends CONTINUE`() {
        val arch = Arch.current()
        val connectNr = Syscall.CONNECT.numberFor(arch)
        val nowNanos = AtomicLong(1_000_000_000L)
        val harness = MockSupervisorHarness(arch, clockNanos = nowNanos::get)
        harness.use { h ->
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true), requestId = 1L)
            h.enqueueNotif(FakeNotif(id = 500L, pid = 4242, nr = connectNr))
            h.awaitCondition { h.hasNotifEvent(500L) }
            nowNanos.addAndGet(TimeUnit.SECONDS.toNanos(6L))
            h.awaitCondition { h.hasReply(500L) && h.expiredEventOrNull(500L) != null }
            assertEquals(NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt(), h.replyFlags(500L))
            val expired = checkNotNull(h.expiredEventOrNull(500L))
            assertEquals(4242, expired.pid)
            assertEquals(connectNr, expired.nr)
        }
    }

    @Test
    fun `fast-continues jimage pread64 in parent process and revokes permanently on close, dup, close_range, or command`() {
        val arch = Arch.current()
        val pread64Nr = Syscall.PREAD64.numberFor(arch)
        val pwrite64Nr = Syscall.PWRITE64.numberFor(arch)
        val openatNr = Syscall.OPENAT.numberFor(arch)
        val readNr = Syscall.READ.numberFor(arch)
        val mmapNr = Syscall.MMAP.numberFor(arch)
        val closeNr = Syscall.CLOSE.numberFor(arch)
        val dup2Nr = JimageFdTracker.dup2SyscallNumber(arch)
        val dup3Nr = JimageFdTracker.dup3SyscallNumber(arch)
        val closeRangeNr = NativeConstants.SYS_CLOSE_RANGE.toInt()
        val statusResults =
            java.util.concurrent.ConcurrentHashMap<String, LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>>()
        statusResults["/proc/4242/task/4243/status"] = LinuxNative.SyscallResult.Success(100L)
        statusResults["/proc/4242/task/4244/status"] = LinuxNative.SyscallResult.Success(100L)
        statusResults["/proc/4242/task/5000/status"] = LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
        statusResults["/proc/4242/task/6000/status"] = LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
        val openHandler: (String) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
            { path -> statusResults[path] ?: LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L) }

        MockSupervisorHarness(
            arch = arch,
            parentPid = 4242,
            initialJimageFd = 9,
            initialBypassTids = setOf(4244),
            openHandler = openHandler,
        ).use { h ->
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true), requestId = 1L)

            // 1. Parent thread pread64(9) bypasses IPC; high-bit spoof and other syscalls forward normally.
            h.enqueueNotif(FakeNotif(id = 800L, pid = 4243, nr = pread64Nr, args = longArrayOf(9L, 0L, 128L, 0L, 0L, 0L)))
            h.awaitCondition { h.hasReply(800L) }
            assertEquals(NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt(), h.replyFlags(800L))
            assertTrue(!h.hasNotifEvent(800L))

            h.enqueueNotif(FakeNotif(id = 801L, pid = 4243, nr = pread64Nr, args = longArrayOf(0x1_0000_0009L, 0L, 128L, 0L, 0L, 0L)))
            h.enqueueNotif(FakeNotif(id = 802L, pid = 4243, nr = pwrite64Nr, args = longArrayOf(9L, 0L, 128L, 0L, 0L, 0L)))
            h.enqueueNotif(FakeNotif(id = 803L, pid = 4243, nr = openatNr, args = longArrayOf(9L, 0L, 0L, 0L, 0L, 0L)))
            h.enqueueNotif(FakeNotif(id = 804L, pid = 4243, nr = readNr, args = longArrayOf(9L, 0L, 128L, 0L, 0L, 0L)))
            h.enqueueNotif(FakeNotif(id = 805L, pid = 4243, nr = mmapNr, args = longArrayOf(0L, 4096L, 1L, 2L, 9L, 0L)))
            h.awaitCondition {
                h.hasNotifEvent(801L) && h.hasNotifEvent(802L) && h.hasNotifEvent(803L) && h.hasNotifEvent(804L) && h.hasNotifEvent(805L)
            }

            // 2. Forked child (ENOENT) neither bypasses pread64 nor revokes parent's jimageFd on close(9).
            h.enqueueNotif(FakeNotif(id = 806L, pid = 5000, nr = pread64Nr, args = longArrayOf(9L, 0L, 128L, 0L, 0L, 0L)))
            h.enqueueNotif(FakeNotif(id = 807L, pid = 5000, nr = closeNr, args = longArrayOf(9L, 0L, 0L, 0L, 0L, 0L)))
            h.enqueueNotif(FakeNotif(id = 808L, pid = 4243, nr = pread64Nr, args = longArrayOf(9L, 0L, 128L, 0L, 0L, 0L)))
            h.awaitCondition { h.hasNotifEvent(806L) && h.hasReply(807L) && h.hasReply(808L) }
            assertTrue(!h.hasNotifEvent(808L), "Forked child close(9) must not revoke parent jimageFd")

            // 3. close_range with CLOSE_RANGE_CLOEXEC does NOT revoke.
            h.enqueueNotif(
                FakeNotif(
                    id = 809L,
                    pid = 4243,
                    nr = closeRangeNr,
                    args = longArrayOf(3L, 0xFFFF_FFFFL, NativeConstants.CLOSE_RANGE_CLOEXEC.toLong(), 0L, 0L, 0L),
                ),
            )
            h.enqueueNotif(FakeNotif(id = 810L, pid = 4243, nr = pread64Nr, args = longArrayOf(9L, 0L, 128L, 0L, 0L, 0L)))
            h.awaitCondition { h.hasReply(809L) && h.hasReply(810L) }
            assertTrue(!h.hasNotifEvent(810L))

            // 4. close(9) even while ruleMask == 0 and from a bypassed TID revokes permanently.
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 0, forwardFutex = false, resetFutexCounts = false), requestId = 2L)
            h.enqueueNotif(FakeNotif(id = 811L, pid = 4244, nr = closeNr, args = longArrayOf(9L, 0L, 0L, 0L, 0L, 0L)))
            h.awaitCondition { h.hasReply(811L) }
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = false), requestId = 3L)
            h.enqueueNotif(FakeNotif(id = 812L, pid = 4243, nr = pread64Nr, args = longArrayOf(9L, 0L, 128L, 0L, 0L, 0L)))
            h.awaitCondition { h.hasNotifEvent(812L) }
        }

        // 5. dup2/dup3, non-cloexec close_range, EACCES membership, and RevokeJimageFd all revoke fail-closed.
        val revokers =
            buildList {
                if (dup2Nr >= 0) add(FakeNotif(id = 900L, pid = 4243, nr = dup2Nr, args = longArrayOf(5L, 9L, 0L, 0L, 0L, 0L)))
                add(FakeNotif(id = 901L, pid = 4243, nr = dup3Nr, args = longArrayOf(5L, 9L, 0L, 0L, 0L, 0L)))
                add(FakeNotif(id = 902L, pid = 4243, nr = closeRangeNr, args = longArrayOf(3L, 0xFFFF_FFFFL, 0L, 0L, 0L, 0L)))
                add(FakeNotif(id = 903L, pid = 6000, nr = closeNr, args = longArrayOf(9L, 0L, 0L, 0L, 0L, 0L)))
            }
        revokers.forEachIndexed { idx, revoker ->
            MockSupervisorHarness(arch = arch, parentPid = 4242, initialJimageFd = 9, openHandler = openHandler).use { h ->
                h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true), requestId = 1L)
                h.enqueueNotif(revoker)
                h.awaitCondition { h.hasReply(revoker.id) }
                val probeId = 950L + idx
                h.enqueueNotif(FakeNotif(id = probeId, pid = 4243, nr = pread64Nr, args = longArrayOf(9L, 0L, 128L, 0L, 0L, 0L)))
                h.awaitCondition { h.hasNotifEvent(probeId) }
            }
        }
        MockSupervisorHarness(arch = arch, parentPid = 4242, initialJimageFd = 9, openHandler = openHandler).use { h ->
            h.sendAndSync(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true), requestId = 1L)
            h.sendAndSync(SupervisorCommand.RevokeJimageFd, requestId = 2L)
            h.enqueueNotif(FakeNotif(id = 990L, pid = 4243, nr = pread64Nr, args = longArrayOf(9L, 0L, 128L, 0L, 0L, 0L)))
            h.awaitCondition { h.hasNotifEvent(990L) }
        }
    }

    @Test
    fun `JimageFdDiscovery finds readable lib modules fd in current JVM and rejects blank or missing paths`() {
        val realNative = LinuxNative.snapshot()
        val discovered = checkNotNull(JimageFdDiscovery.discover(realNative))
        assertTrue(discovered.fd >= 0)
        assertTrue(discovered.realPath.endsWith("/lib/modules"))
        assertTrue(JimageFdDiscovery.verifyUnchanged(realNative, discovered))
        assertNull(JimageFdDiscovery.resolveJimageRealPath(null))
        assertNull(JimageFdDiscovery.resolveJimageRealPath("   "))
        assertNull(JimageFdDiscovery.resolveJimageRealPath("/nonexistent/mazewall-jdk-home"))
    }

    private fun verifyBypass(
        h: MockSupervisorHarness,
        writeNr: Int,
    ) {
        h.enqueueNotif(FakeNotif(id = 1L, pid = 900, nr = writeNr))
        h.awaitCondition { h.hasReply(1L) }
        assertEquals(NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt(), h.replyFlags(1L))
        assertTrue(!h.hasNotifEvent(1L))
    }

    private fun verifyConcurrentHolds(
        h: MockSupervisorHarness,
        writeNr: Int,
    ) {
        h.enqueueNotif(FakeNotif(id = 10L, pid = 101, nr = writeNr))
        h.enqueueNotif(FakeNotif(id = 11L, pid = 102, nr = writeNr))
        h.awaitCondition { h.hasNotifEvent(10L) && h.hasNotifEvent(11L) }
        h.send(SupervisorCommand.ValidateAndCommit(10L, dev.mazewall.kernelhound.internal.testing.CommitDecision.HOLD_BARRIER, timeoutMs = 500))
        h.send(SupervisorCommand.ValidateAndCommit(11L, dev.mazewall.kernelhound.internal.testing.CommitDecision.HOLD_BARRIER, timeoutMs = 500))
        h.awaitCondition { h.commitOkCount() == 2 }
        assertTrue(!h.hasReply(10L) && !h.hasReply(11L))
    }

    private fun verifyStaleCommit(
        h: MockSupervisorHarness,
        writeNr: Int,
    ) {
        h.markStaleOnSecondValidation(12L)
        h.enqueueNotif(FakeNotif(id = 12L, pid = 103, nr = writeNr))
        h.awaitCondition { h.hasNotifEvent(12L) }
        h.send(SupervisorCommand.ValidateAndCommit(12L, dev.mazewall.kernelhound.internal.testing.CommitDecision.HOLD_BARRIER, timeoutMs = 500))
        h.awaitCondition { h.hasCommitStale(12L) }
    }

    private fun verifyFutexCounting(
        h: MockSupervisorHarness,
        futexNr: Int,
    ) {
        h.enqueueNotif(FakeNotif(id = 20L, pid = 200, nr = futexNr))
        h.enqueueNotif(FakeNotif(id = 21L, pid = 200, nr = futexNr))
        h.awaitCondition { h.hasReply(20L) && h.hasReply(21L) }
        assertTrue(!h.hasNotifEvent(20L) && !h.hasNotifEvent(21L))
        h.send(SupervisorCommand.QueryFutex(requestId = 77L, tids = listOf(200)))
        h.awaitCondition { h.hasFutexResponse(77L) }
        assertEquals(mapOf(200 to 2L), h.futexCounts(77L))
    }

    private fun verifyPassThrough(
        h: MockSupervisorHarness,
        writeNr: Int,
    ) {
        h.sendAndSync(SupervisorCommand.EnterPassThrough, requestId = 78L)
        h.enqueueNotif(FakeNotif(id = 30L, pid = 104, nr = writeNr))
        h.awaitCondition { h.hasReply(30L) }
        assertTrue(!h.hasNotifEvent(30L))
    }

    private class FakeNotif(
        val id: Long,
        val pid: Int,
        val nr: Int,
        val args: LongArray = LongArray(6),
    )

    private class SentReply(
        val id: Long,
        val flags: Int,
    )

    private class MockSupervisorHarness(
        arch: Arch,
        clockNanos: () -> Long = System::nanoTime,
        initialBypassTids: Set<Int> = emptySet(),
        private val continuousNotifNr: Int? = null,
        private val continuousPid: Int = 0,
        private val nextNotifId: AtomicLong = AtomicLong(1L),
        private val onEnterPassThrough: () -> Unit = {},
        parentPid: Int = -1,
        initialJimageFd: Int = -1,
        private val openHandler: ((String) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)? = null,
    ) : AutoCloseable {
        private val socketHup = AtomicBoolean(false)
        private val parentExited = AtomicBoolean(false)
        private val listenerHup = AtomicBoolean(false)
        private val listenerPollReady = AtomicBoolean(false)
        private val incomingNotifs = LinkedBlockingQueue<FakeNotif>()
        private val clientToDaemon = LinkedBlockingQueue<ByteArray>()
        private val daemonToClient = ByteArrayOutputStream()
        private val sentReplies = CopyOnWriteArrayList<SentReply>()
        private val invalidIds = mutableSetOf<Long>()
        private val validCalls = mutableMapOf<Long, Int>()
        private val lock = Any()
        private val clientReadBuffer = ArrayDeque<Byte>()
        private val eventsOut = CopyOnWriteArrayList<SupervisorEvent>()
        private val engine = MockNativeEngine()
        private val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(SOCKET_FD, FileDescriptorRole.UnixSocket)
        private val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(LISTENER_FD, FileDescriptorRole.SeccompNotif)
        private val runFailure = AtomicReference<Throwable?>(null)
        private val thread: Thread

        init {
            wireEngineCallbacks()
            if (openHandler != null) {
                engine.fileSystem.onOpen = { path, _, _ -> openHandler.invoke(readCString(path)) }
            }
            val mode =
                TestSupervisorDaemonMode(
                    native = engine,
                    clockNanos = clockNanos,
                    arch = arch,
                    parentPid = parentPid,
                    initialJimageFd = initialJimageFd,
                )
            thread =
                Thread({
                    try {
                        mode.runLoop(
                            socketFd = socketFd,
                            listenerFd = listenerFd,
                            parentPidfd = PARENT_PIDFD,
                            initialBypassTids = initialBypassTids,
                            onEnterPassThrough = onEnterPassThrough,
                        )
                    } catch (t: Throwable) {
                        runFailure.set(t)
                    }
                }).apply {
                    isDaemon = true
                    start()
                }
        }

        fun send(command: SupervisorCommand) {
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(command))
        }

        fun sendRawBytes(bytes: ByteArray) {
            clientToDaemon.add(bytes)
        }

        fun failureOrNull(): Throwable? = runFailure.get()

        fun awaitExit(timeoutMillis: Long = 3_000L) {
            thread.join(timeoutMillis)
        }

        fun sendAndSync(
            command: SupervisorCommand,
            requestId: Long,
        ) {
            send(command)
            send(SupervisorCommand.QueryFutex(requestId, emptyList()))
            awaitCondition { hasFutexResponse(requestId) }
        }

        fun enqueueNotif(notif: FakeNotif) {
            incomingNotifs.add(notif)
        }

        fun triggerListenerHup() {
            listenerHup.set(true)
        }

        fun triggerClientHup() {
            socketHup.set(true)
        }

        fun idValidCallCount(id: Long): Int = synchronized(lock) { validCalls[id] ?: 0 }

        fun markStaleOnSecondValidation(id: Long) {
            synchronized(lock) { invalidIds.add(id) }
        }

        fun hasReply(id: Long): Boolean = sentReplies.any { it.id == id }

        fun replyFlags(id: Long): Int = sentReplies.first { it.id == id }.flags

        fun hasNotifEvent(id: Long): Boolean = eventsOut.any { it is SupervisorEvent.Notification && it.notifId == id }

        fun commitOkCount(): Int = eventsOut.count { it is SupervisorEvent.CommitOk }

        fun hasCommitStale(id: Long): Boolean = eventsOut.any { it is SupervisorEvent.CommitStale && it.notifId == id }

        fun expiredEventOrNull(id: Long): SupervisorEvent.InspectionExpired? = eventsOut.filterIsInstance<SupervisorEvent.InspectionExpired>().firstOrNull { it.notifId == id }

        fun hasFutexResponse(reqId: Long): Boolean = eventsOut.any { it is SupervisorEvent.FutexCounts && it.requestId == reqId }

        fun futexCounts(reqId: Long): Map<Int, Long> = eventsOut.filterIsInstance<SupervisorEvent.FutexCounts>().first { it.requestId == reqId }.counts

        fun awaitCondition(
            timeoutSec: Long = 5L,
            predicate: () -> Boolean,
        ) {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSec)
            while (System.nanoTime() < deadline) {
                drainEvents()
                if (predicate()) return
                LockSupport.parkNanos(5_000_000L)
            }
            drainEvents()
            throw AssertionError("Condition timed out; events=$eventsOut replies=$sentReplies")
        }

        override fun close() {
            parentExited.set(true)
            thread.join(2_000L)
            if (socketFd.isLiveForIo()) socketFd.close(engine.fileSystem)
            if (listenerFd.isLiveForIo()) listenerFd.close(engine.fileSystem)
        }

        private fun drainEvents() {
            val bytes = synchronized(lock) { daemonToClient.toByteArray().also { daemonToClient.reset() } }
            if (bytes.isNotEmpty()) {
                eventsOut.addAll(TestSupervisorProtocol.decodeEventsStream(bytes))
            }
        }

        private fun wireEngineCallbacks() {
            engine.memory.onRead = { _, buf, count -> readFromClient(buf, count) }
            engine.memory.onWrite = { _, buf, count -> writeToClient(buf, count) }
            engine.onIoctl = { _, req, arg -> handleIoctl(req, arg) }
            engine.onPoll = { fds, nfds, _ -> handlePoll(fds, nfds) }
        }

        private fun readFromClient(
            buf: ManagedSegment,
            count: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
            synchronized(lock) {
                while (true) {
                    val chunk = clientToDaemon.poll() ?: break
                    chunk.forEach { clientReadBuffer.addLast(it) }
                }
                if (clientReadBuffer.isEmpty()) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                } else {
                    val n = minOf(count.toInt(), clientReadBuffer.size)
                    val arr = ByteArray(n) { clientReadBuffer.removeFirst() }
                    ManagedSegment.copy(arr, 0, buf, 0L, n)
                    LinuxNative.SyscallResult.Success(n.toLong())
                }
            }

        private fun writeToClient(
            buf: ManagedSegment,
            count: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
            synchronized(lock) {
                val arr = ByteArray(count.toInt())
                ManagedSegment.copy(buf, 0L, arr, 0, arr.size)
                daemonToClient.write(arr)
                LinuxNative.SyscallResult.Success(count)
            }

        private fun handleIoctl(
            req: Long,
            arg: ManagedSegment,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
            when (req) {
                IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> handleRecv(arg)
                IoctlCommand.SECCOMP_IOCTL_NOTIF_ID_VALID.code -> handleIdValid(arg)
                IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                    sentReplies += SentReply(arg.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET), arg.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET))
                    LinuxNative.SyscallResult.Success(0L)
                }
                else -> LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
            }

        private fun handleRecv(arg: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            // Mirror Linux kernel contract: SECCOMP_IOCTL_NOTIF_RECV ignores O_NONBLOCK and blocks when empty.
            if (!listenerPollReady.getAndSet(false)) {
                return error("SECCOMP_IOCTL_NOTIF_RECV invoked without a preceding POLLIN-ready poll()")
            }
            val existing = ByteArray(Layouts.SECCOMP_NOTIF_SIZE.toInt())
            ManagedSegment.copy(arg, 0L, existing, 0, existing.size)
            if (existing.any { it != 0.toByte() }) return LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
            val streamNr = continuousNotifNr
            val next =
                if (streamNr != null) {
                    FakeNotif(id = nextNotifId.getAndIncrement(), pid = continuousPid, nr = streamNr)
                } else {
                    incomingNotifs.poll()
                }
            checkNotNull(next) { "SECCOMP_IOCTL_NOTIF_RECV called with no pending notification (would block in kernel)" }
            arg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, next.id)
            arg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, next.pid)
            arg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, next.nr)
            for (i in 0 until 6) {
                arg.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + i * 8L, next.args.getOrElse(i) { 0L })
            }
            return LinuxNative.SyscallResult.Success(0L)
        }

        private fun handleIdValid(arg: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            val id = arg.readLong(0L)
            val stale =
                synchronized(lock) {
                    val c = (validCalls[id] ?: 0) + 1
                    validCalls[id] = c
                    id in invalidIds && c >= 2
                }
            return if (stale) {
                LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }

        private fun handlePoll(
            fds: ManagedSegment,
            nfds: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            var ready = 0
            val stride = Layouts.POLLFD_SIZE
            for (i in 0 until nfds.toInt()) {
                val revents = computeRevents(fds.readInt(i * stride + Layouts.POLLFD_FD_OFFSET), fds.readShort(i * stride + Layouts.POLLFD_EVENTS_OFFSET).toInt())
                fds.writeShort(i * stride + Layouts.POLLFD_REVENTS_OFFSET, revents.toShort())
                if (revents != 0) ready++
            }
            if (ready == 0 && continuousNotifNr == null) LockSupport.parkNanos(2_000_000L)
            return LinuxNative.SyscallResult.Success(ready.toLong())
        }

        private fun computeRevents(
            fd: Int,
            events: Int,
        ): Int {
            var revents = 0
            val wantIn = (events and NativeConstants.POLLIN.toInt()) != 0
            if (fd == LISTENER_FD) {
                if (listenerHup.get()) {
                    revents = revents or NativeConstants.POLLHUP.toInt()
                    listenerPollReady.set(false)
                } else if (wantIn && (continuousNotifNr != null || incomingNotifs.isNotEmpty())) {
                    revents = revents or NativeConstants.POLLIN.toInt()
                    listenerPollReady.set(true)
                } else {
                    listenerPollReady.set(false)
                }
            }
            if (fd == SOCKET_FD) {
                val hasIn = synchronized(lock) { clientReadBuffer.isNotEmpty() || clientToDaemon.isNotEmpty() }
                if (hasIn && wantIn) revents = revents or NativeConstants.POLLIN.toInt()
                if ((events and NativeConstants.POLLOUT.toInt()) != 0) revents = revents or NativeConstants.POLLOUT.toInt()
                if (socketHup.get()) revents = revents or NativeConstants.POLLHUP.toInt()
            }
            if (fd == PARENT_PIDFD && parentExited.get()) {
                revents = revents or NativeConstants.POLLIN.toInt()
            }
            return revents
        }

        private fun readCString(seg: ManagedSegment): String {
            val maxBytes = seg.byteSize().toInt().coerceAtMost(4096)
            val bytes = ByteArray(maxBytes)
            ManagedSegment.copy(seg, 0L, bytes, 0, maxBytes)
            val nulIdx = bytes.indexOf(0.toByte())
            val len = if (nulIdx >= 0) nulIdx else bytes.size
            return String(bytes, 0, len, StandardCharsets.UTF_8)
        }
    }

    private companion object {
        const val SOCKET_FD = 40
        const val LISTENER_FD = 41
        const val PARENT_PIDFD = 42
    }
}
