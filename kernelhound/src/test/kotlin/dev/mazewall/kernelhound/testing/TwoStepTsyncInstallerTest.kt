@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readIntAcquire
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeIntRelease
import dev.mazewall.ffi.memory.writeLongRelease
import dev.mazewall.kernelhound.internal.testing.TestProfilerBpfFilter
import dev.mazewall.kernelhound.internal.testing.TwoStepTsyncInstaller
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

// @ref: docs/architecture/proposal-testing-profiler.md

class TwoStepTsyncInstallerTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    fun `normal Step 1 to Step 2 handshake adopts published fd once, wakes PROCEED, and completes`() {
        assumeTrue(isLinux)
        val arch = Arch.current()
        val realNative = LinuxNative.snapshot()
        val adoptedFds = CopyOnWriteArrayList<Int>()
        val events = CopyOnWriteArrayList<String>()
        val wrapped = trackingEngine(realNative, adoptedFds)

        withSocketPair(realNative) { clientFd, peerFd ->
            try {
                val returned =
                    TwoStepTsyncInstaller.runHandshakeCoordinator(
                        native = wrapped,
                        arch = arch,
                        clientFd = clientFd,
                        testFilter = TestProfilerBpfFilter.compile(arch, -1),
                        dummyAllow = TestProfilerBpfFilter.compileDummyAllow(arch),
                        onListenerUnavailable = { events.add("unavailable:$it") },
                        hooks =
                            TwoStepTsyncInstaller.HandshakeHooks(
                                seccompNotifFdSnapshot = { emptySet() },
                                step1FastSpinMs = 5L,
                                handshakeTimeoutMs = 2_000L,
                                installerBody = { slot, handshake, _, _ ->
                                    val seg = slot.segment
                                    handshake.markPrewarmDone()
                                    awaitSnapshotOrAbort(handshake)
                                    seg.writeInt(TwoStepTsyncInstaller.ERRNO_SLOT_OFFSET, 0)
                                    seg.writeLongRelease(TwoStepTsyncInstaller.RESULT_SLOT_OFFSET, 77L)
                                    awaitGateClear(seg)
                                    events.add("installer-cmd:${handshake.command}")
                                    if (handshake.command == TwoStepTsyncInstaller.HandshakeCommand.PROCEED) {
                                        handshake.tsyncOutcome.set(TwoStepTsyncInstaller.TSYNC_OUTCOME_OK)
                                    }
                                },
                                transferAndAck = { listenerFd, _ ->
                                    events.add("transfer:${listenerFd.value}")
                                    listenerFd.claimForClose()
                                },
                                wakeGate = { slot, handshake, cmd ->
                                    events.add("wake:$cmd")
                                    val accepted = handshake.transitionCommand(cmd)
                                    assertTrue(accepted || cmd == TwoStepTsyncInstaller.HandshakeCommand.ABORT)
                                    slot.segment.writeIntRelease(TwoStepTsyncInstaller.GATE_WORD_OFFSET, 0)
                                },
                            ),
                    )
                assertSame(clientFd, returned)
                assertEquals(listOf(77), adoptedFds.toList())
                assertEquals(listOf("transfer:77", "wake:PROCEED", "installer-cmd:PROCEED"), events.toList())
            } finally {
                if (clientFd.isLiveForIo()) clientFd.close(realNative.fileSystem)
                if (peerFd.isLiveForIo()) peerFd.close(realNative.fileSystem)
            }
        }
    }

    @Test
    fun `Layer 2 proc self fd rescue transfers stalled listener once, unblocks installer, verifies match, and completes TSYNC`() {
        assumeTrue(isLinux)
        val arch = Arch.current()
        val realNative = LinuxNative.snapshot()
        val adoptedFds = CopyOnWriteArrayList<Int>()
        val events = CopyOnWriteArrayList<String>()
        val transferred = CountDownLatch(1)
        val snapshotCalls = AtomicInteger(0)
        val wrapped = trackingEngine(realNative, adoptedFds)

        withSocketPair(realNative) { clientFd, peerFd ->
            try {
                val returned =
                    TwoStepTsyncInstaller.runHandshakeCoordinator(
                        native = wrapped,
                        arch = arch,
                        clientFd = clientFd,
                        testFilter = TestProfilerBpfFilter.compile(arch, -1),
                        dummyAllow = TestProfilerBpfFilter.compileDummyAllow(arch),
                        onListenerUnavailable = { events.add("unavailable:$it") },
                        hooks =
                            TwoStepTsyncInstaller.HandshakeHooks(
                                seccompNotifFdSnapshot = {
                                    if (snapshotCalls.getAndIncrement() == 0) setOf(5) else setOf(5, 99)
                                },
                                step1FastSpinMs = 5L,
                                handshakeTimeoutMs = 2_000L,
                                installerBody = { slot, handshake, _, _ ->
                                    val seg = slot.segment
                                    handshake.markPrewarmDone()
                                    awaitSnapshotOrAbort(handshake)
                                    // Simulate a hot-safepoint stall after kernel created fd=99 and before RESULT_SLOT publish.
                                    assertTrue(transferred.await(2L, TimeUnit.SECONDS))
                                    events.add("installer-publish")
                                    seg.writeInt(TwoStepTsyncInstaller.ERRNO_SLOT_OFFSET, 0)
                                    seg.writeLongRelease(TwoStepTsyncInstaller.RESULT_SLOT_OFFSET, 99L)
                                    awaitGateClear(seg)
                                    events.add("installer-cmd:${handshake.command}")
                                    if (handshake.command == TwoStepTsyncInstaller.HandshakeCommand.PROCEED) {
                                        handshake.tsyncOutcome.set(TwoStepTsyncInstaller.TSYNC_OUTCOME_OK)
                                    }
                                },
                                transferAndAck = { listenerFd, _ ->
                                    events.add("transfer:${listenerFd.value}")
                                    listenerFd.claimForClose()
                                    transferred.countDown()
                                },
                                wakeGate = { slot, handshake, cmd ->
                                    events.add("wake:$cmd")
                                    val accepted = handshake.transitionCommand(cmd)
                                    assertTrue(accepted || cmd == TwoStepTsyncInstaller.HandshakeCommand.ABORT)
                                    slot.segment.writeIntRelease(TwoStepTsyncInstaller.GATE_WORD_OFFSET, 0)
                                },
                            ),
                    )
                assertSame(clientFd, returned)
                assertEquals(listOf(99), adoptedFds.toList())
                assertEquals(listOf("transfer:99", "installer-publish", "wake:PROCEED", "installer-cmd:PROCEED"), events.toList())
            } finally {
                if (clientFd.isLiveForIo()) clientFd.close(realNative.fileSystem)
                if (peerFd.isLiveForIo()) peerFd.close(realNative.fileSystem)
            }
        }
    }

    @Test
    fun `no proc self fd snapshot or rescue runs during prewarm and foreign fd opened during prewarm is not hijacked`() {
        assumeTrue(isLinux)
        val arch = Arch.current()
        val realNative = LinuxNative.snapshot()
        val adoptedFds = CopyOnWriteArrayList<Int>()
        val events = CopyOnWriteArrayList<String>()
        val snapshotCalls = AtomicInteger(0)
        val snapshotCallsDuringPrewarm = AtomicInteger(-1)
        val wrapped = trackingEngine(realNative, adoptedFds)

        withSocketPair(realNative) { clientFd, peerFd ->
            try {
                val returned =
                    TwoStepTsyncInstaller.runHandshakeCoordinator(
                        native = wrapped,
                        arch = arch,
                        clientFd = clientFd,
                        testFilter = TestProfilerBpfFilter.compile(arch, -1),
                        dummyAllow = TestProfilerBpfFilter.compileDummyAllow(arch),
                        onListenerUnavailable = { events.add("unavailable:$it") },
                        hooks =
                            TwoStepTsyncInstaller.HandshakeHooks(
                                seccompNotifFdSnapshot = {
                                    snapshotCalls.incrementAndGet()
                                    // Simulate foreign seccomp_unotify fd=42 opened while installer was still prewarming.
                                    setOf(5, 42)
                                },
                                step1FastSpinMs = 5L,
                                handshakeTimeoutMs = 2_000L,
                                installerBody = { slot, handshake, _, _ ->
                                    val seg = slot.segment
                                    // Sleep well past step1FastSpinMs (5 ms) before finishing prewarm.
                                    Thread.sleep(60L)
                                    snapshotCallsDuringPrewarm.set(snapshotCalls.get())
                                    handshake.markPrewarmDone()
                                    awaitSnapshotOrAbort(handshake)
                                    // Delay past step1FastSpinMs after SnapshotTaken so rescue actively diffs against {5, 42}.
                                    Thread.sleep(30L)
                                    seg.writeInt(TwoStepTsyncInstaller.ERRNO_SLOT_OFFSET, 0)
                                    seg.writeLongRelease(TwoStepTsyncInstaller.RESULT_SLOT_OFFSET, 99L)
                                    awaitGateClear(seg)
                                    if (handshake.command == TwoStepTsyncInstaller.HandshakeCommand.PROCEED) {
                                        handshake.tsyncOutcome.set(TwoStepTsyncInstaller.TSYNC_OUTCOME_OK)
                                    }
                                },
                                transferAndAck = { listenerFd, _ ->
                                    events.add("transfer:${listenerFd.value}")
                                    listenerFd.claimForClose()
                                },
                                wakeGate = { slot, handshake, cmd ->
                                    val accepted = handshake.transitionCommand(cmd)
                                    assertTrue(accepted || cmd == TwoStepTsyncInstaller.HandshakeCommand.ABORT)
                                    slot.segment.writeIntRelease(TwoStepTsyncInstaller.GATE_WORD_OFFSET, 0)
                                },
                            ),
                    )
                assertSame(clientFd, returned)
                assertEquals(0, snapshotCallsDuringPrewarm.get(), "Snapshot must not run before PrewarmDone")
                assertTrue(snapshotCalls.get() >= 2, "Expected baseline snapshot + post-fastSpin diff poll, got ${snapshotCalls.get()}")
                assertEquals(listOf(99), adoptedFds.toList(), "Foreign fd=42 opened during prewarm must not be hijacked")
                assertEquals(listOf("transfer:99"), events.toList())
            } finally {
                if (clientFd.isLiveForIo()) clientFd.close(realNative.fileSystem)
                if (peerFd.isLiveForIo()) peerFd.close(realNative.fileSystem)
            }
        }
    }

    @Test
    fun `Layer 2 rescue fails closed when published result does not match rescued fd`() {
        assumeTrue(isLinux)
        val arch = Arch.current()
        val realNative = LinuxNative.snapshot()
        val adoptedFds = CopyOnWriteArrayList<Int>()
        val transferred = CountDownLatch(1)
        val snapshotCalls = AtomicInteger(0)
        val wrapped = trackingEngine(realNative, adoptedFds)

        withSocketPair(realNative) { clientFd, peerFd ->
            try {
                val ex =
                    assertThrows<IllegalStateException> {
                        TwoStepTsyncInstaller.runHandshakeCoordinator(
                            native = wrapped,
                            arch = arch,
                            clientFd = clientFd,
                            testFilter = TestProfilerBpfFilter.compile(arch, -1),
                            dummyAllow = TestProfilerBpfFilter.compileDummyAllow(arch),
                            onListenerUnavailable = {},
                            hooks =
                                TwoStepTsyncInstaller.HandshakeHooks(
                                    seccompNotifFdSnapshot = {
                                        if (snapshotCalls.getAndIncrement() == 0) emptySet() else setOf(99)
                                    },
                                    step1FastSpinMs = 5L,
                                    handshakeTimeoutMs = 2_000L,
                                    installerBody = { slot, handshake, _, _ ->
                                        val seg = slot.segment
                                        handshake.markPrewarmDone()
                                        awaitSnapshotOrAbort(handshake)
                                        assertTrue(transferred.await(2L, TimeUnit.SECONDS))
                                        seg.writeInt(TwoStepTsyncInstaller.ERRNO_SLOT_OFFSET, 0)
                                        seg.writeLongRelease(TwoStepTsyncInstaller.RESULT_SLOT_OFFSET, 100L)
                                    },
                                    transferAndAck = { listenerFd, _ ->
                                        listenerFd.claimForClose()
                                        transferred.countDown()
                                    },
                                    wakeGate = { slot, handshake, cmd ->
                                        val accepted = handshake.transitionCommand(cmd)
                                        assertTrue(accepted || cmd == TwoStepTsyncInstaller.HandshakeCommand.ABORT)
                                        slot.segment.writeIntRelease(TwoStepTsyncInstaller.GATE_WORD_OFFSET, 0)
                                    },
                                ),
                        )
                    }
                assertTrue(ex.message!!.contains("did not match"), ex.message)
                assertEquals(listOf(99), adoptedFds.toList())
            } finally {
                if (clientFd.isLiveForIo()) clientFd.close(realNative.fileSystem)
                if (peerFd.isLiveForIo()) peerFd.close(realNative.fileSystem)
            }
        }
    }

    @Test
    fun `Step 1 listener-unavailable errnos throw UnsupportedKernelFeatureException and other errnos throw IllegalStateException`() {
        assumeTrue(isLinux)
        val arch = Arch.current()
        val realNative = LinuxNative.snapshot()
        val unavailableErrnos = listOf(16, NativeConstants.EPERM, NativeConstants.EACCES, NativeConstants.ENOSYS)

        for (errno in unavailableErrnos) {
            val recorded = CopyOnWriteArrayList<String>()
            withSocketPair(realNative) { clientFd, peerFd ->
                try {
                    assertThrows<UnsupportedKernelFeatureException> {
                        TwoStepTsyncInstaller.runHandshakeCoordinator(
                            native = realNative,
                            arch = arch,
                            clientFd = clientFd,
                            testFilter = TestProfilerBpfFilter.compile(arch, -1),
                            dummyAllow = TestProfilerBpfFilter.compileDummyAllow(arch),
                            onListenerUnavailable = { recorded.add(it) },
                            hooks =
                                TwoStepTsyncInstaller.HandshakeHooks(
                                    seccompNotifFdSnapshot = { emptySet() },
                                    step1FastSpinMs = 5L,
                                    handshakeTimeoutMs = 2_000L,
                                    installerBody = { slot, handshake, _, _ ->
                                        val seg = slot.segment
                                        handshake.markPrewarmDone()
                                        awaitSnapshotOrAbort(handshake)
                                        seg.writeInt(TwoStepTsyncInstaller.ERRNO_SLOT_OFFSET, errno)
                                        seg.writeLongRelease(TwoStepTsyncInstaller.RESULT_SLOT_OFFSET, -1L)
                                    },
                                    transferAndAck = { _, _ -> error("transferAndAck must not run on error") },
                                    wakeGate = { slot, handshake, cmd ->
                                        val accepted = handshake.transitionCommand(cmd)
                                        assertTrue(accepted || cmd == TwoStepTsyncInstaller.HandshakeCommand.ABORT)
                                        slot.segment.writeIntRelease(TwoStepTsyncInstaller.GATE_WORD_OFFSET, 0)
                                    },
                                ),
                        )
                    }
                    assertEquals(1, recorded.size, "Expected onListenerUnavailable for errno=$errno")
                    assertTrue(recorded.single().contains("($errno)"), recorded.single())
                } finally {
                    if (clientFd.isLiveForIo()) clientFd.close(realNative.fileSystem)
                    if (peerFd.isLiveForIo()) peerFd.close(realNative.fileSystem)
                }
            }
        }

        withSocketPair(realNative) { clientFd, peerFd ->
            try {
                val ex =
                    assertThrows<IllegalStateException> {
                        TwoStepTsyncInstaller.runHandshakeCoordinator(
                            native = realNative,
                            arch = arch,
                            clientFd = clientFd,
                            testFilter = TestProfilerBpfFilter.compile(arch, -1),
                            dummyAllow = TestProfilerBpfFilter.compileDummyAllow(arch),
                            onListenerUnavailable = { error("EFAULT must not mark listener unavailable") },
                            hooks =
                                TwoStepTsyncInstaller.HandshakeHooks(
                                    seccompNotifFdSnapshot = { emptySet() },
                                    step1FastSpinMs = 5L,
                                    handshakeTimeoutMs = 2_000L,
                                    installerBody = { slot, handshake, _, _ ->
                                        val seg = slot.segment
                                        handshake.markPrewarmDone()
                                        awaitSnapshotOrAbort(handshake)
                                        seg.writeInt(TwoStepTsyncInstaller.ERRNO_SLOT_OFFSET, NativeConstants.EFAULT)
                                        seg.writeLongRelease(TwoStepTsyncInstaller.RESULT_SLOT_OFFSET, -1L)
                                    },
                                    transferAndAck = { _, _ -> error("transferAndAck must not run on error") },
                                    wakeGate = { slot, handshake, cmd ->
                                        val accepted = handshake.transitionCommand(cmd)
                                        assertTrue(accepted || cmd == TwoStepTsyncInstaller.HandshakeCommand.ABORT)
                                        slot.segment.writeIntRelease(TwoStepTsyncInstaller.GATE_WORD_OFFSET, 0)
                                    },
                                ),
                        )
                    }
                assertTrue(ex.message!!.contains("errno=${NativeConstants.EFAULT}"), ex.message)
            } finally {
                if (clientFd.isLiveForIo()) clientFd.close(realNative.fileSystem)
                if (peerFd.isLiveForIo()) peerFd.close(realNative.fileSystem)
            }
        }
    }

    @Test
    fun `PreStep1Phase FSM rejects snapshot before prewarm and duplicate markPrewarmDone`() {
        val state = TwoStepTsyncInstaller.TsyncHandshakeState()
        assertEquals(TwoStepTsyncInstaller.PreStep1Phase.Prewarming, state.phase)

        val snapEx = assertThrows<IllegalStateException> { state.markSnapshotTaken() }
        assertTrue(snapEx.message!!.contains("before prewarm"), snapEx.message)

        state.markPrewarmDone()
        assertEquals(TwoStepTsyncInstaller.PreStep1Phase.PrewarmDone, state.phase)
        assertThrows<IllegalStateException> { state.markPrewarmDone() }

        state.markSnapshotTaken()
        assertEquals(TwoStepTsyncInstaller.PreStep1Phase.SnapshotTaken, state.phase)
        assertThrows<IllegalStateException> { state.markSnapshotTaken() }
    }

    @Test
    fun `HandshakeCommand rejects PROCEED after ABORT and preserves PROCEED and phase against late ABORT`() {
        val aborted = TwoStepTsyncInstaller.TsyncHandshakeState()
        assertTrue(aborted.transitionCommand(TwoStepTsyncInstaller.HandshakeCommand.ABORT))
        assertEquals(TwoStepTsyncInstaller.HandshakeCommand.ABORT, aborted.command)
        assertEquals(TwoStepTsyncInstaller.PreStep1Phase.Aborted, aborted.phase)
        aborted.markPrewarmDone()
        aborted.markSnapshotTaken()
        assertEquals(TwoStepTsyncInstaller.PreStep1Phase.Aborted, aborted.phase)
        assertThrows<IllegalStateException> {
            aborted.transitionCommand(TwoStepTsyncInstaller.HandshakeCommand.PROCEED)
        }

        val proceeded = TwoStepTsyncInstaller.TsyncHandshakeState()
        proceeded.markPrewarmDone()
        proceeded.markSnapshotTaken()
        assertTrue(proceeded.transitionCommand(TwoStepTsyncInstaller.HandshakeCommand.PROCEED))
        assertEquals(TwoStepTsyncInstaller.HandshakeCommand.PROCEED, proceeded.command)
        assertTrue(!proceeded.transitionCommand(TwoStepTsyncInstaller.HandshakeCommand.ABORT))
        assertEquals(TwoStepTsyncInstaller.HandshakeCommand.PROCEED, proceeded.command)
        assertEquals(TwoStepTsyncInstaller.PreStep1Phase.SnapshotTaken, proceeded.phase)
        assertThrows<IllegalArgumentException> {
            proceeded.transitionCommand(TwoStepTsyncInstaller.HandshakeCommand.WAIT)
        }
    }

    @Test
    fun `HandshakeBuffers enforces SharedSegment, non-null, alignment, size, and full-range disjointness`() {
        NativeArena.ofShared().use { arena ->
            val shared = arena.allocate(TwoStepTsyncInstaller.HANDSHAKE_SEGMENT_BYTES * 3L, 8L)
            val first = shared.asSlice(0L, TwoStepTsyncInstaller.HANDSHAKE_SEGMENT_BYTES)
            val overlapping = shared.asSlice(8L, TwoStepTsyncInstaller.HANDSHAKE_SEGMENT_BYTES)
            val wideFirst = shared.asSlice(0L, TwoStepTsyncInstaller.HANDSHAKE_SEGMENT_BYTES * 2L)
            val second = shared.asSlice(TwoStepTsyncInstaller.HANDSHAKE_SEGMENT_BYTES, TwoStepTsyncInstaller.HANDSHAKE_SEGMENT_BYTES)
            val unaligned = shared.asSlice(1L, TwoStepTsyncInstaller.HANDSHAKE_SEGMENT_BYTES)
            val tooShort = shared.asSlice(0L, TwoStepTsyncInstaller.HANDSHAKE_SEGMENT_BYTES - 1L)

            assertThrows<IllegalArgumentException> {
                TwoStepTsyncInstaller.HandshakeBuffers.fromSegments(first, first)
            }
            assertThrows<IllegalArgumentException> {
                TwoStepTsyncInstaller.HandshakeBuffers.fromSegments(first, overlapping)
            }
            assertThrows<IllegalArgumentException> {
                TwoStepTsyncInstaller.HandshakeBuffers.fromSegments(wideFirst, second)
            }
            assertThrows<IllegalArgumentException> {
                TwoStepTsyncInstaller.HandshakeBuffers.fromSegments(unaligned, shared.asSlice(48L, TwoStepTsyncInstaller.HANDSHAKE_SEGMENT_BYTES))
            }
            assertThrows<IllegalArgumentException> {
                TwoStepTsyncInstaller.HandshakeBuffers.fromSegments(tooShort, second)
            }
            assertThrows<IllegalArgumentException> {
                TwoStepTsyncInstaller.HandshakeBuffers.fromSegments(dev.mazewall.ffi.memory.ManagedSegment.NULL, second)
            }

            NativeArena.ofConfined().use { confinedArena ->
                val confined = confinedArena.allocate(TwoStepTsyncInstaller.HANDSHAKE_SEGMENT_BYTES, 8L)
                assertThrows<IllegalArgumentException> {
                    TwoStepTsyncInstaller.HandshakeBuffers.fromSegments(confined, second)
                }
                assertThrows<IllegalArgumentException> {
                    TwoStepTsyncInstaller.HandshakeBuffers.fromSegments(first, confined)
                }
            }

            val valid = TwoStepTsyncInstaller.HandshakeBuffers.fromSegments(first, second)
            assertEquals(first, valid.handshake.segment)
            assertEquals(second, valid.prewarm.segment)
        }
    }

    @Test
    fun `PREWARM_GATE_C2_ITERS meets or exceeds C2 Tier-4 compilation threshold`() {
        assertTrue(
            TwoStepTsyncInstaller.PREWARM_GATE_C2_ITERS >= TwoStepTsyncInstaller.MIN_C2_TIER4_ITERS,
            "Expected PREWARM_GATE_C2_ITERS (${TwoStepTsyncInstaller.PREWARM_GATE_C2_ITERS}) >= MIN_C2_TIER4_ITERS (${TwoStepTsyncInstaller.MIN_C2_TIER4_ITERS})",
        )
    }

    private fun awaitSnapshotOrAbort(handshake: TwoStepTsyncInstaller.TsyncHandshakeState) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L)
        while (handshake.phase != TwoStepTsyncInstaller.PreStep1Phase.SnapshotTaken &&
            handshake.phase != TwoStepTsyncInstaller.PreStep1Phase.Aborted &&
            handshake.command == TwoStepTsyncInstaller.HandshakeCommand.WAIT &&
            System.nanoTime() < deadline
        ) {
            Thread.onSpinWait()
        }
    }

    private fun awaitGateClear(seg: dev.mazewall.ffi.memory.ManagedSegment) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L)
        while (seg.readIntAcquire(TwoStepTsyncInstaller.GATE_WORD_OFFSET) != 0 && System.nanoTime() < deadline) {
            Thread.onSpinWait()
        }
    }

    private fun trackingEngine(
        delegate: NativeEngine,
        adoptedFds: MutableList<Int>,
    ): NativeEngine {
        val wrappedRaw =
            object : RawSyscallOperations by delegate.raw {
                override fun adoptSeccompListenerFd(fd: Int): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
                    adoptedFds.add(fd)
                    return delegate.raw.adoptSeccompListenerFd(fd)
                }
            }
        return object : NativeEngine by delegate {
            override val raw: RawSyscallOperations get() = wrappedRaw
        }
    }

    private fun withSocketPair(
        native: NativeEngine,
        block: (
            FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ) -> Unit,
    ) {
        NativeArena.ofConfined().use { arena ->
            val sv = arena.allocate(Int.SIZE_BYTES.toLong() * 2L, Int.SIZE_BYTES.toLong())
            val res =
                native.networking.socketpair(
                    NativeConstants.AF_UNIX,
                    NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC,
                    0,
                    sv,
                )
            check(res is LinuxNative.SyscallResult.Success) { "socketpair failed: $res" }
            val receipts = res.descriptorReceipts
            val clientFd = receipts[0].consume(FileDescriptorRole.UnixSocket)
            val peerFd = receipts[1].consume(FileDescriptorRole.UnixSocket)
            block(clientFd, peerFd)
        }
    }
}
