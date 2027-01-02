@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.ffi.TestingFfiLayouts
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

class Commit2PoolAndWireTest {
    private fun dbMeta(
        fd: Int,
        cookie: Long,
    ) = ObservedFdMetadata(
        fd = fd,
        kind = FdKind.DB_SOCKET,
        nonBlocking = true,
        path = null,
        peer = NetworkEndpoint("127.0.0.1", 5432),
        soCookie = cookie,
        device = 1L,
        inode = cookie,
    )

    private fun obs(
        syscall: Syscall,
        meta: ObservedFdMetadata,
        threadId: Long,
        notifId: Long = 0L,
        inFlight: Int = 1,
    ) = IoSyscallObservation(
        syscall = syscall,
        syscallNumber = 0,
        fdMeta = meta,
        pathOperand = null,
        correlation = TaskCorrelation(1L, threadId, "t-$threadId", true, true, emptyList(), "t-$threadId"),
        offsetMillis = 0.0,
        afterScopeClose = false,
        concurrentInFlight = inFlight,
        isScopeAffiliated = true,
        eventMeta = IoEventMeta(tid = threadId.toInt(), notifId = notifId),
    )

    @Test
    fun `sequential pool reuse passes only when owner is inactive in READ_PHASE with single in-flight syscall`() {
        val activeOwners = HashSet<Long>()
        val spec = IoBoundarySpec
            .builder()
            .networkPolicy(
                dev.mazewall.kernelhound.api.NetworkPolicy
                .unrestricted(trackedPorts = setOf(5432)),
            ).forbidConcurrentFdSharing(true)
            .build()
        val meta = dbMeta(fd = 10, cookie = 1001L)

        // 1. Sequential wrapped reuse: owner 1 finishes WRITE->READ and exits, owner 2 takes socket -> PASS
        val passEval = IoBoundaryEvaluator(spec) { it in activeOwners }
        activeOwners.add(1L)
        passEval.evaluateSyscall(obs(Syscall.WRITE, meta, threadId = 1L, notifId = 1L))
        passEval.onCommit(1L, valid = true)
        passEval.evaluateSyscall(obs(Syscall.READ, meta, threadId = 1L, notifId = 2L))
        passEval.onCommit(2L, valid = true)
        activeOwners.remove(1L)
        activeOwners.add(2L)
        passEval.evaluateSyscall(obs(Syscall.WRITE, meta, threadId = 2L, notifId = 3L))
        passEval.onCommit(3L, valid = true)
        assertTrue(passEval.violations().isEmpty(), "Expected sequential reuse to pass: ${passEval.violations()}")

        // 2. Owner still active -> FAIL
        val activeEval = IoBoundaryEvaluator(spec) { it in activeOwners }
        activeOwners.clear()
        activeOwners.add(1L)
        activeEval.evaluateSyscall(obs(Syscall.WRITE, meta, threadId = 1L))
        activeEval.evaluateSyscall(obs(Syscall.READ, meta, threadId = 1L))
        activeEval.evaluateSyscall(obs(Syscall.WRITE, meta, threadId = 2L))
        assertEquals(ViolationRule.CONCURRENT_FD_SHARING, activeEval.violations().single().rule)

        // 3. Unanswered WRITE_PHASE handoff -> FAIL even when owner inactive
        val writeEval = IoBoundaryEvaluator(spec) { false }
        writeEval.evaluateSyscall(obs(Syscall.WRITE, meta, threadId = 1L))
        writeEval.evaluateSyscall(obs(Syscall.WRITE, meta, threadId = 2L))
        assertEquals(ViolationRule.CONCURRENT_FD_SHARING, writeEval.violations().single().rule)

        // 4. Concurrent in-flight > 1 -> FAIL even when owner inactive and READ_PHASE
        val concEval = IoBoundaryEvaluator(spec) { false }
        concEval.evaluateSyscall(obs(Syscall.WRITE, meta, threadId = 1L))
        concEval.evaluateSyscall(obs(Syscall.READ, meta, threadId = 1L))
        concEval.evaluateSyscall(obs(Syscall.WRITE, meta, threadId = 2L, inFlight = 2))
        assertEquals(ViolationRule.CONCURRENT_FD_SHARING, concEval.violations().single().rule)
    }

    @Test
    fun `isLogicalThreadActiveInScope tracks scope opener and nested bindings`() {
        ActiveTaskRegistry.runInScope { outerScope ->
            val openerId = Thread.currentThread().threadId()
            assertTrue(ActiveTaskRegistry.isLogicalThreadActiveInScope(outerScope, openerId))
            assertFalse(ActiveTaskRegistry.isLogicalThreadActiveInScope(outerScope, openerId + 9999L))
            ActiveTaskRegistry.runInScope { innerScope ->
                assertTrue(ActiveTaskRegistry.isLogicalThreadActiveInScope(outerScope, openerId))
                assertTrue(ActiveTaskRegistry.isLogicalThreadActiveInScope(innerScope, openerId))
            }
            assertTrue(ActiveTaskRegistry.isLogicalThreadActiveInScope(outerScope, openerId))
        }
    }

    @Test
    fun `maxActiveDbSockets enforces distinct committed DB socket limit`() {
        val spec = IoBoundarySpec
            .builder()
            .networkPolicy(
                dev.mazewall.kernelhound.api.NetworkPolicy
                .unrestricted(trackedPorts = setOf(5432)),
            ).maxActiveDbSockets(1)
            .build()
        val evaluator = IoBoundaryEvaluator(spec)
        evaluator.evaluateSyscall(obs(Syscall.WRITE, dbMeta(fd = 10, cookie = 100L), threadId = 1L, notifId = 1L))
        evaluator.onCommit(1L, valid = true)
        evaluator.evaluateSyscall(obs(Syscall.READ, dbMeta(fd = 10, cookie = 100L), threadId = 1L, notifId = 2L))
        evaluator.onCommit(2L, valid = true)
        assertTrue(evaluator.violations().isEmpty())

        evaluator.evaluateSyscall(obs(Syscall.WRITE, dbMeta(fd = 11, cookie = 200L), threadId = 1L, notifId = 3L))
        evaluator.onCommit(3L, valid = true)
        assertEquals(ViolationRule.MAX_ACTIVE_DB_SOCKETS_EXCEEDED, evaluator.violations().single().rule)
    }

    @Test
    fun `PayloadMemoryReader reads 20-segment iovec and sendmmsg payload`() {
        val native = dev.mazewall.platform.engine.LinuxNative
            .snapshot()
        val selfTid = native.process.gettid()
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val iovStride = TestingFfiLayouts.IOVEC_SIZE.toInt()
        val iovCount = 20

        NativeArena.ofConfined().use { arena ->
            val iovTableSeg = arena.allocate((iovCount * iovStride).toLong(), 8L)
            for (i in 0 until iovCount) {
                val seg = arena.allocate(1L, 1L)
                dev.mazewall.ffi.memory.ManagedSegment
                    .copy(byteArrayOf(('A' + i).code.toByte()), 0, seg, 0L, 1)
                iovTableSeg.writeLong((i * iovStride).toLong() + Layouts.IOVEC_BASE_OFFSET, seg.address())
                iovTableSeg.writeLong((i * iovStride).toLong() + Layouts.IOVEC_LEN_OFFSET, 1L)
            }
            val msghdrSeg = arena.allocate(TestingFfiLayouts.MSGHDR_SIZE, 8L)
            msghdrSeg.writeLong(Layouts.MSGHDR_IOV_OFFSET, iovTableSeg.address())
            msghdrSeg.writeLong(Layouts.MSGHDR_IOVLEN_OFFSET, iovCount.toLong())

            with(arena) {
                val writevSample = reader.readWritePayload(selfTid, Syscall.WRITEV, longArrayOf(3L, iovTableSeg.address(), iovCount.toLong()))
                assertNotNull(writevSample)
                assertEquals("ABCDEFGHIJKLMNOPQRST", String(writevSample!!.previewBytes, StandardCharsets.US_ASCII))

                val sendmmsgSample = reader.readWritePayload(selfTid, Syscall.SENDMMSG, longArrayOf(3L, msghdrSeg.address(), 1L, 0L))
                assertNotNull(sendmmsgSample)
                assertEquals("ABCDEFGHIJKLMNOPQRST", String(sendmmsgSample!!.previewBytes, StandardCharsets.US_ASCII))

                assertNull(reader.readWritePayload(selfTid, Syscall.SENDMMSG, longArrayOf(3L, msghdrSeg.address(), 0L, 0L)))
            }
        }
    }
}
