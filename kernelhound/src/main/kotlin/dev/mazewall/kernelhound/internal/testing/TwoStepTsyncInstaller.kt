@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.SharedSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readIntAcquire
import dev.mazewall.ffi.memory.readLongAcquire
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeIntRelease
import dev.mazewall.ffi.memory.writeLongRelease
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.kernelhound.internal.scoped.ProcReadlink
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.seccomp.BpfProgram
import dev.mazewall.seccomp.BpfStatus
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Two-Step TSYNC installer driving Step 1 (`seccomp(NEW_LISTENER)`) through a critical zero-allocation
 * downcall directly into a BPF-bypassed `FUTEX_WAIT_BITSET_PRIVATE` handshake gate, with a belt-and-suspenders
 * `/proc/self/fd` `anon_inode:seccomp notify` rescue path if HotSpot stalls before Step 1 publishes.
 *
 * The `/proc/self/fd` diff rescue assumes a single installer runs per JVM at a time, and defers
 * snapshotting until after prewarm finishes (while the installer is still unfiltered) so foreign
 * descriptors opened during prewarm are never misidentified or hijacked.
 */
internal object TwoStepTsyncInstaller {
    internal const val HANDSHAKE_TIMEOUT_MS: Long = 10_000L
    internal const val STEP1_FAST_SPIN_MS: Long = 50L
    internal const val HANDSHAKE_SEGMENT_BYTES: Long = 24L
    internal const val RESULT_SLOT_OFFSET: Long = 0L
    internal const val ERRNO_SLOT_OFFSET: Long = 8L
    internal const val GATE_WORD_OFFSET: Long = 12L

    internal const val PREWARM_GATE_C2_ITERS: Int = 15_000
    internal const val MIN_C2_TIER4_ITERS: Int = 10_000
    internal const val TSYNC_OUTCOME_OK: Long = 0L

    private const val SHARED_ARENA_BYTES: Long = HANDSHAKE_SEGMENT_BYTES * 2L
    private const val ALIGN_8: Long = 8L
    private const val PREWARM_SOCKET_ITERS: Int = 50
    private const val PREWARM_POST_STEP1_ITERS: Int = 300
    private const val SECCOMP_NOTIFY_LINK_TARGET: String = "anon_inode:seccomp notify"
    private const val LINK_BUF_BYTES: Long = 256L
    private const val HEX_RADIX: Int = 16

    internal typealias HandshakeCommand = TsyncHandshakeCommand

    internal typealias PreStep1Phase = TsyncPreStep1Phase

    internal sealed interface HandshakeSlot {
        val segment: ManagedSegment
    }

    internal sealed interface PrewarmSlot {
        val segment: ManagedSegment
    }

    private class HandshakeSlotImpl(
        override val segment: SharedSegment,
    ) : HandshakeSlot

    private class PrewarmSlotImpl(
        override val segment: SharedSegment,
    ) : PrewarmSlot

    internal class HandshakeBuffers private constructor(
        val handshake: HandshakeSlot,
        val prewarm: PrewarmSlot,
    ) {
        companion object {
            fun allocate(arena: NativeArena): HandshakeBuffers {
                val sharedBuf = arena.allocate(SHARED_ARENA_BYTES, ALIGN_8)
                return fromSegments(
                    sharedBuf.asSlice(0L, HANDSHAKE_SEGMENT_BYTES),
                    sharedBuf.asSlice(HANDSHAKE_SEGMENT_BYTES, HANDSHAKE_SEGMENT_BYTES),
                )
            }

            fun fromSegments(
                handshake: ManagedSegment,
                prewarm: ManagedSegment,
            ): HandshakeBuffers {
                require(handshake is SharedSegment) { "Handshake segment must be a SharedSegment" }
                require(prewarm is SharedSegment) { "Prewarm segment must be a SharedSegment" }
                val hSize = handshake.byteSize()
                val pSize = prewarm.byteSize()
                require(hSize >= HANDSHAKE_SEGMENT_BYTES) {
                    "Handshake segment too small: $hSize < $HANDSHAKE_SEGMENT_BYTES"
                }
                require(pSize >= HANDSHAKE_SEGMENT_BYTES) {
                    "Prewarm segment too small: $pSize < $HANDSHAKE_SEGMENT_BYTES"
                }
                val hStart = handshake.address()
                val pStart = prewarm.address()
                require(hStart != 0L && pStart != 0L) {
                    "Handshake and prewarm segment addresses must be non-null"
                }
                val alignMask = ALIGN_8 - 1L
                require((hStart and alignMask) == 0L && (pStart and alignMask) == 0L) {
                    "Handshake and prewarm segments must be 8-byte aligned"
                }
                val cmp = java.lang.Long.compareUnsigned(hStart, pStart)
                require(
                    (cmp < 0 && java.lang.Long.compareUnsigned(pStart - hStart, hSize) >= 0) ||
                        (cmp > 0 && java.lang.Long.compareUnsigned(hStart - pStart, pSize) >= 0),
                ) {
                    "Handshake and prewarm native segments must be disjoint"
                }
                return HandshakeBuffers(HandshakeSlotImpl(handshake), PrewarmSlotImpl(prewarm))
            }
        }
    }

    internal class TsyncHandshakeState {
        private val snapshotRef: AtomicReference<TsyncHandshakeSnapshot> = AtomicReference(TsyncHandshakeSnapshot.Initial)
        val tsyncOutcome: AtomicLong = AtomicLong(Long.MIN_VALUE)
        val failure: AtomicReference<Throwable?> = AtomicReference(null)

        val snapshot: TsyncHandshakeSnapshot
            get() = snapshotRef.get()

        val phase: TsyncPreStep1Phase
            get() = snapshotRef.get().phase

        val command: TsyncHandshakeCommand
            get() = snapshotRef.get().command

        fun markPrewarmDone() {
            while (true) {
                val cur = snapshotRef.get()
                when (val result = TsyncHandshakeMachine.markPrewarmDone(cur)) {
                    is TsyncTransitionResult.Updated ->
                        if (result.snapshot == cur || snapshotRef.compareAndSet(cur, result.snapshot)) return
                    is TsyncTransitionResult.Invalid -> error(result.reason)
                }
            }
        }

        fun markSnapshotTaken() {
            while (true) {
                val cur = snapshotRef.get()
                when (val result = TsyncHandshakeMachine.markSnapshotTaken(cur)) {
                    is TsyncTransitionResult.Updated ->
                        if (result.snapshot == cur || snapshotRef.compareAndSet(cur, result.snapshot)) return
                    is TsyncTransitionResult.Invalid -> error(result.reason)
                }
            }
        }

        fun transitionCommand(next: TsyncHandshakeCommand): Boolean {
            require(next != TsyncHandshakeCommand.WAIT) { "Cannot transition handshake command back to WAIT" }
            while (true) {
                val cur = snapshotRef.get()
                when (val result = TsyncHandshakeMachine.transitionCommand(cur, next)) {
                    is TsyncTransitionResult.Updated ->
                        if (result.snapshot == cur || snapshotRef.compareAndSet(cur, result.snapshot)) {
                            return result.applied
                        }
                    is TsyncTransitionResult.Invalid -> error(result.reason)
                }
            }
        }
    }

    private sealed interface Step1Outcome {
        data class Published(
            val rawResult: Long,
            val errno: Int,
        ) : Step1Outcome

        data class Rescued(
            val fd: Int,
        ) : Step1Outcome
    }

    fun installAndHandshake(
        native: NativeEngine,
        arch: Arch,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        inspectorTid: Int,
        samplerTid: Int,
        jimageFd: Int,
        onListenerUnavailable: (String) -> Unit,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        TestProfilerHandshakeWire.sendHello(native, clientFd, inspectorTid, samplerTid, jimageFd)
        val testFilter = TestProfilerBpfFilter.compile(arch, jimageFd)
        val dummyAllow = TestProfilerBpfFilter.compileDummyAllow(arch)
        return runHandshakeCoordinator(
            native = native,
            arch = arch,
            clientFd = clientFd,
            testFilter = testFilter,
            dummyAllow = dummyAllow,
            onListenerUnavailable = onListenerUnavailable,
        )
    }

    internal data class HandshakeHooks(
        val seccompNotifFdSnapshot: () -> Set<Int>,
        val step1FastSpinMs: Long = STEP1_FAST_SPIN_MS,
        val handshakeTimeoutMs: Long = HANDSHAKE_TIMEOUT_MS,
        val installerBody: ((HandshakeSlot, TsyncHandshakeState, BpfProgram<BpfStatus.Verified>, BpfProgram<BpfStatus.Verified>) -> Unit)? = null,
        val transferAndAck: (FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>, TsyncHandshakeState) -> Unit,
        val wakeGate: (HandshakeSlot, TsyncHandshakeState, HandshakeCommand) -> Unit,
    )

    internal fun runHandshakeCoordinator(
        native: NativeEngine,
        arch: Arch,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        testFilter: BpfProgram<BpfStatus.Verified>,
        dummyAllow: BpfProgram<BpfStatus.Verified>,
        onListenerUnavailable: (String) -> Unit,
        hooks: HandshakeHooks =
            HandshakeHooks(
                seccompNotifFdSnapshot = { snapshotSeccompNotifFds(native) },
                transferAndAck = { listenerFd, handshake -> transferListenerAndAwaitAck(native, clientFd, listenerFd, handshake) },
                wakeGate = { handshakeSlot, handshake, cmd ->
                    wakeHandshakeGate(native, Syscall.FUTEX.numberFor(arch).toLong(), handshake, handshakeSlot, cmd)
                },
            ),
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        val handshake = TsyncHandshakeState()
        var committed = false

        // SUPPRESSION-RATIONALE: [lifecycle-safety] Intentionally leak the 48-byte arena if the installer thread remains alive on handshake/prewarm segments or futex.
        @Suppress("MissingUseCall")
        val gateArena = NativeArena.ofShared()
        var installer: Thread? = null
        try {
            val buffers = HandshakeBuffers.allocate(gateArena)
            val handshakeSegment = buffers.handshake.segment
            val prewarmSegment = buffers.prewarm.segment
            handshakeSegment.writeInt(ERRNO_SLOT_OFFSET, 0)
            handshakeSegment.writeIntRelease(GATE_WORD_OFFSET, TestProfilerBpfFilter.HANDSHAKE_FUTEX_VAL)
            handshakeSegment.writeLongRelease(RESULT_SLOT_OFFSET, Long.MIN_VALUE)
            prewarmSegment.writeInt(ERRNO_SLOT_OFFSET, 0)
            prewarmSegment.writeIntRelease(GATE_WORD_OFFSET, 0)
            prewarmSegment.writeLongRelease(RESULT_SLOT_OFFSET, Long.MIN_VALUE)

            val installerHook = hooks.installerBody
            val startedInstaller =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .inheritInheritableThreadLocals(false)
                    .name("mazewall-test-tsync-installer")
                    .start {
                        if (installerHook != null) {
                            installerHook(buffers.handshake, handshake, testFilter, dummyAllow)
                        } else {
                            runTwoStepTsyncInstaller(native, arch, handshake, buffers, testFilter, dummyAllow)
                        }
                    }
            installer = startedInstaller
            var firstJoinTimedOut = false
            try {
                when (
                    val outcome =
                        awaitStep1OrRescue(
                            handshakeSlot = buffers.handshake,
                            handshake = handshake,
                            seccompNotifFdSnapshot = hooks.seccompNotifFdSnapshot,
                            step1FastSpinMs = hooks.step1FastSpinMs,
                            handshakeTimeoutMs = hooks.handshakeTimeoutMs,
                        )
                ) {
                    is Step1Outcome.Published -> {
                        val listenerFd =
                            adoptPublishedListener(native, outcome.rawResult, outcome.errno, handshake, onListenerUnavailable)
                        hooks.transferAndAck(listenerFd, handshake)
                    }
                    is Step1Outcome.Rescued -> {
                        val listenerFd = native.raw.adoptSeccompListenerFd(outcome.fd)
                        hooks.transferAndAck(listenerFd, handshake)
                        awaitPublishedAfterRescue(buffers.handshake, handshake, outcome.fd, hooks.handshakeTimeoutMs)
                    }
                }
                hooks.wakeGate(buffers.handshake, handshake, HandshakeCommand.PROCEED)
                startedInstaller.join(hooks.handshakeTimeoutMs)
                if (startedInstaller.isAlive) {
                    firstJoinTimedOut = true
                    error("Timed out waiting for Step 2 TSYNC installer exit")
                }
                handshake.failure.get()?.let { throw IllegalStateException("Step 2 TSYNC failed", it) }
                val tsyncRes = handshake.tsyncOutcome.get()
                check(tsyncRes == TSYNC_OUTCOME_OK) { "Two-step TSYNC installer did not complete cleanly (outcome=$tsyncRes)" }
                committed = true
                return clientFd
            } finally {
                try {
                    if (!committed) hooks.wakeGate(buffers.handshake, handshake, HandshakeCommand.ABORT)
                } finally {
                    if (!firstJoinTimedOut) startedInstaller.join(hooks.handshakeTimeoutMs)
                }
            }
        } finally {
            try {
                if (installer?.isAlive != true) gateArena.close()
            } finally {
                if (!committed && clientFd.isLiveForIo()) clientFd.close(native.fileSystem)
            }
        }
    }

    internal fun snapshotSeccompNotifFds(native: NativeEngine): Set<Int> {
        val entries =
            try {
                File("/proc/self/fd").list() ?: return emptySet()
            } catch (_: SecurityException) {
                return emptySet()
            }
        val out = HashSet<Int>()
        NativeArena.ofConfined().use { arena ->
            val linkBuf = arena.allocate(LINK_BUF_BYTES, 1L)
            for (name in entries) {
                val fd = name.toIntOrNull() ?: continue
                if (fd < 0) continue
                val target = ProcReadlink.read(native, arena, "/proc/self/fd/$fd", linkBuf)
                if (target == SECCOMP_NOTIFY_LINK_TARGET) {
                    out.add(fd)
                }
            }
        }
        return out
    }

    // SUPPRESSION-RATIONALE: [daemon-boundary] Installer thread must capture any failure to unblock awaitStep1OrRescue and exit cleanly.
    @Suppress("TooGenericExceptionCaught")
    private fun runTwoStepTsyncInstaller(
        native: NativeEngine,
        arch: Arch,
        handshake: TsyncHandshakeState,
        buffers: HandshakeBuffers,
        testFilter: BpfProgram<BpfStatus.Verified>,
        dummyAllow: BpfProgram<BpfStatus.Verified>,
    ) {
        try {
            check(!Thread.currentThread().isVirtual) {
                "Two-step TSYNC seccomp installation must execute on a platform thread"
            }
            val handshakeSegment = buffers.handshake.segment
            NativeArena.ofConfined().use { arena ->
                val packedTest = with(arena) { native.memory.newSockFProg(testFilter.instructions) }
                val packedDummy = with(arena) { native.memory.newSockFProg(dummyAllow.instructions) }
                val seccompNr = arch.seccompSyscallNumber.toLong()
                val futexNr = Syscall.FUTEX.numberFor(arch).toLong()
                val modeVal = NativeConstants.SECCOMP_SET_MODE_FILTER.toLong()
                val newListenerVal = NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER
                val modeArg = NativeArg.LongArg(modeVal)
                val tsyncArg = NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong())
                val dummyProgArg = NativeArg.MemoryArg(packedDummy)
                prewarmInstallerThread(native, arch, seccompNr, futexNr, modeArg, newListenerVal, tsyncArg, handshake, buffers.prewarm)
                handshake.markPrewarmDone()
                while (handshake.snapshot.isWaitingForSnapshot) {
                    Thread.sleep(1L)
                }
                if (!handshake.snapshot.canProceedToStep1) return
                native.process
                    .prctl(PrctlCommand.SetNoNewPrivs(enabled = true))
                    .getOrThrow("prctl(PR_SET_NO_NEW_PRIVS)")
                if (!handshake.snapshot.canProceedToStep1) return
                native.raw.seccompNewListenerAndWaitGate(
                    seccompNr = seccompNr,
                    mode = modeVal,
                    flags = newListenerVal,
                    progAddr = packedTest.address(),
                    futexNr = futexNr,
                    handshakeSegment = handshakeSegment,
                    futexWaitOp = TestProfilerBpfFilter.HANDSHAKE_FUTEX_OP.toLong(),
                    futexExpectedVal = TestProfilerBpfFilter.HANDSHAKE_FUTEX_VAL.toLong(),
                    futexBitset = TestProfilerBpfFilter.HANDSHAKE_FUTEX_BITSET.toLong(),
                )
                val step1Result = handshakeSegment.readLongAcquire(RESULT_SLOT_OFFSET)
                val gateWord = handshakeSegment.readIntAcquire(GATE_WORD_OFFSET)
                val currentCommand = handshake.command
                val abortFailure = if (step1Result >= 0L) detectGateWaitAbort(gateWord, step1Result, currentCommand) else null
                when {
                    step1Result < 0L -> {
                        val _ = handshake.transitionCommand(HandshakeCommand.ABORT)
                    }
                    abortFailure != null -> {
                        handshake.failure.compareAndSet(null, abortFailure)
                        val _ = handshake.transitionCommand(HandshakeCommand.ABORT)
                    }
                    currentCommand == HandshakeCommand.PROCEED ->
                        handshake.tsyncOutcome.set(runRawTsync(native, seccompNr, modeArg, tsyncArg, dummyProgArg))
                }
            }
        } catch (t: Error) {
            handshake.failure.set(t)
            throw t
        } catch (t: Exception) {
            handshake.failure.set(t)
        }
    }

    private fun prewarmInstallerThread(
        native: NativeEngine,
        arch: Arch,
        seccompNr: Long,
        futexNr: Long,
        modeArg: NativeArg.LongArg,
        newListenerVal: Long,
        tsyncArg: NativeArg.LongArg,
        handshake: TsyncHandshakeState,
        prewarmSlot: PrewarmSlot,
    ) {
        val prewarmSegment = prewarmSlot.segment
        val _ = handshake.command
        val _ = handshake.tsyncOutcome.get()
        handshake.tsyncOutcome.set(Long.MIN_VALUE)
        val socketNr = arch[Syscall.SOCKET].toLong()
        val domainArg = NativeArg.LongArg(NativeConstants.AF_UNIX.toLong())
        val typeArg = NativeArg.LongArg((NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC).toLong())
        val protoArg = NativeArg.LongArg(0L)
        repeat(PREWARM_SOCKET_ITERS) {
            val warmSock = native.raw.syscall(socketNr, domainArg, typeArg, protoArg)
            warmSock.getFdOrThrow("prewarm socket", FileDescriptorRole.UnixSocket).close(native.fileSystem)
        }
        val getpidNr = Syscall.GETPID.numberFor(arch).toLong()
        val modeVal = modeArg.asLong
        val waitOp = TestProfilerBpfFilter.HANDSHAKE_FUTEX_OP.toLong()
        val expectedVal = TestProfilerBpfFilter.HANDSHAKE_FUTEX_VAL.toLong()
        val bitset = TestProfilerBpfFilter.HANDSHAKE_FUTEX_BITSET.toLong()
        repeat(PREWARM_POST_STEP1_ITERS) {
            val _ = runRawTsync(native, seccompNr, modeArg, tsyncArg, NativeArg.NullArg)
            handshake.tsyncOutcome.set(Long.MIN_VALUE)
        }
        // Keep PrewarmSlot separate from HandshakeSlot so host polling never observes prewarm writes.
        // Run past C2 Tier-4 threshold (~10k) so criticalSyscall3Raw -> writeInt -> writeLongRelease -> rawSyscall6
        // executes straight-line with no C1/interpreter safepoint poll before _thread_in_native futex sleep.
        prewarmSegment.writeIntRelease(GATE_WORD_OFFSET, 0)
        repeat(PREWARM_GATE_C2_ITERS) {
            native.raw.seccompNewListenerAndWaitGate(
                seccompNr = seccompNr,
                mode = modeVal,
                flags = newListenerVal,
                progAddr = 0L,
                futexNr = futexNr,
                handshakeSegment = prewarmSegment,
                futexWaitOp = waitOp,
                futexExpectedVal = expectedVal,
                futexBitset = bitset,
            )
            val _ = prewarmSegment.readLongAcquire(RESULT_SLOT_OFFSET)
            val _ = prewarmSegment.readInt(ERRNO_SLOT_OFFSET)
            // Warm success + do { futex(EAGAIN) } while exit path with getpid() and gateWord == 0.
            native.raw.seccompNewListenerAndWaitGate(
                seccompNr = getpidNr,
                mode = 0L,
                flags = 0L,
                progAddr = 0L,
                futexNr = futexNr,
                handshakeSegment = prewarmSegment,
                futexWaitOp = waitOp,
                futexExpectedVal = expectedVal,
                futexBitset = bitset,
            )
            // Warm rawSyscall6 != -1L branch (normal futex wakeup returning 0) so C2 does not emit
            // an unstable_if uncommon trap at `if (callRes == -1L)` while seccomp is active.
            native.raw.seccompNewListenerAndWaitGate(
                seccompNr = getpidNr,
                mode = 0L,
                flags = 0L,
                progAddr = 0L,
                futexNr = getpidNr,
                handshakeSegment = prewarmSegment,
                futexWaitOp = 0L,
                futexExpectedVal = expectedVal,
                futexBitset = 0L,
            )
        }
        prewarmSegment.writeInt(ERRNO_SLOT_OFFSET, 0)
        prewarmSegment.writeIntRelease(GATE_WORD_OFFSET, 0)
        prewarmSegment.writeLongRelease(RESULT_SLOT_OFFSET, Long.MIN_VALUE)
    }

    private fun wakeHandshakeGate(
        native: NativeEngine,
        futexNr: Long,
        handshake: TsyncHandshakeState,
        handshakeSlot: HandshakeSlot,
        command: HandshakeCommand,
    ) {
        val handshakeSegment = handshakeSlot.segment
        // Publish command before clearing gateWord (release) so an early/spurious wakeup never observes HandshakeCommand.WAIT.
        val _ = handshake.transitionCommand(command)
        handshakeSegment.writeIntRelease(GATE_WORD_OFFSET, 0)
        val _ =
            native.raw.syscall(
                futexNr,
                NativeArg.LongArg(handshakeSegment.address() + GATE_WORD_OFFSET),
                NativeArg.LongArg(TestProfilerBpfFilter.HANDSHAKE_FUTEX_WAKE_OP.toLong()),
                NativeArg.LongArg(1L),
                NativeArg.NullArg,
                NativeArg.NullArg,
                NativeArg.LongArg(TestProfilerBpfFilter.HANDSHAKE_FUTEX_BITSET.toLong()),
            )
    }

    private fun runRawTsync(
        native: NativeEngine,
        seccompNr: Long,
        modeArg: NativeArg.LongArg,
        tsyncArg: NativeArg.LongArg,
        dummyProgArg: NativeArg,
    ): Long {
        while (true) {
            val res = native.raw.syscall(seccompNr, modeArg, tsyncArg, dummyProgArg)
            if (res is LinuxNative.SyscallResult.Error) {
                if (res.errno == NativeConstants.EINTR) continue
                return -res.errno.toLong()
            }
            if (res is LinuxNative.SyscallResult.Success) {
                return if (res.value <= 0L) TSYNC_OUTCOME_OK else res.value
            }
        }
    }

    private fun adoptPublishedListener(
        native: NativeEngine,
        rawResult: Long,
        errno: Int,
        handshake: TsyncHandshakeState,
        onListenerUnavailable: (String) -> Unit,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        if (rawResult < 0L) {
            val _ = handshake.transitionCommand(HandshakeCommand.ABORT)
            if (isListenerUnavailableErrno(errno)) {
                val msg = formatListenerUnavailableMessage(errno)
                onListenerUnavailable(msg)
                throw UnsupportedKernelFeatureException(
                    "Linux kernel/environment lacks $msg required by KernelHound.${toolRoutingSuffix(isLinux = true)}",
                )
            }
            error("seccomp(NEW_LISTENER) failed with errno=$errno")
        }
        var listenerAcquired = false
        return try {
            require(rawResult <= Int.MAX_VALUE.toLong()) { "seccomp(NEW_LISTENER) returned out-of-range fd: $rawResult" }
            native.raw.adoptSeccompListenerFd(rawResult.toInt()).also {
                listenerAcquired = true
            }
        } finally {
            if (!listenerAcquired) {
                val _ = handshake.transitionCommand(HandshakeCommand.ABORT)
            }
        }
    }

    private fun awaitStep1OrRescue(
        handshakeSlot: HandshakeSlot,
        handshake: TsyncHandshakeState,
        seccompNotifFdSnapshot: () -> Set<Int>,
        step1FastSpinMs: Long,
        handshakeTimeoutMs: Long,
    ): Step1Outcome {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(handshakeTimeoutMs)
        val earlyPublished = awaitPrewarmReady(handshakeSlot, handshake, deadline)
        return if (earlyPublished != null) {
            earlyPublished
        } else {
            val preExistingNotifFds = seccompNotifFdSnapshot()
            handshake.markSnapshotTaken()
            awaitStep1AfterSnapshot(
                handshakeSlot = handshakeSlot,
                handshake = handshake,
                preExistingNotifFds = preExistingNotifFds,
                seccompNotifFdSnapshot = seccompNotifFdSnapshot,
                step1FastSpinMs = step1FastSpinMs,
                deadline = deadline,
            )
        }
    }

    private fun awaitPrewarmReady(
        handshakeSlot: HandshakeSlot,
        handshake: TsyncHandshakeState,
        deadline: Long,
    ): Step1Outcome.Published? {
        val handshakeSegment = handshakeSlot.segment
        while (true) {
            handshake.failure.get()?.let { throw IllegalStateException("Step 1 NEW_LISTENER failed", it) }
            val rawResult = handshakeSegment.readLongAcquire(RESULT_SLOT_OFFSET)
            if (rawResult != Long.MIN_VALUE) {
                return Step1Outcome.Published(rawResult, handshakeSegment.readInt(ERRNO_SLOT_OFFSET))
            }
            val currentSnapshot = handshake.snapshot
            when (val currentPhase = currentSnapshot.phase) {
                TsyncPreStep1Phase.Prewarming -> {
                    check(System.nanoTime() < deadline) { "Timed out waiting for Step 1 installer prewarm" }
                    Thread.sleep(1L)
                }
                TsyncPreStep1Phase.PrewarmDone -> return null
                TsyncPreStep1Phase.Aborted -> {
                    handshake.failure.get()?.let { throw IllegalStateException("Step 1 handshake aborted during prewarm", it) }
                    error("Step 1 handshake aborted while awaiting prewarm")
                }
                TsyncPreStep1Phase.SnapshotTaken ->
                    error("Unexpected PreStep1Phase while awaiting prewarm: $currentPhase")
            }
        }
    }

    private fun awaitStep1AfterSnapshot(
        handshakeSlot: HandshakeSlot,
        handshake: TsyncHandshakeState,
        preExistingNotifFds: Set<Int>,
        seccompNotifFdSnapshot: () -> Set<Int>,
        step1FastSpinMs: Long,
        deadline: Long,
    ): Step1Outcome {
        val handshakeSegment = handshakeSlot.segment
        val fastSpinUntil = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(step1FastSpinMs)
        while (true) {
            handshake.failure.get()?.let { throw IllegalStateException("Step 1 NEW_LISTENER failed", it) }
            val rawResult = handshakeSegment.readLongAcquire(RESULT_SLOT_OFFSET)
            if (rawResult != Long.MIN_VALUE) {
                return Step1Outcome.Published(rawResult, handshakeSegment.readInt(ERRNO_SLOT_OFFSET))
            }
            val current = System.nanoTime()
            check(current < deadline) { "Timed out waiting for Step 1 NEW_LISTENER install" }
            if (current < fastSpinUntil) {
                Thread.onSpinWait()
            } else {
                val newFds = seccompNotifFdSnapshot() - preExistingNotifFds
                if (newFds.size == 1) {
                    val raceResult = handshakeSegment.readLongAcquire(RESULT_SLOT_OFFSET)
                    return if (raceResult != Long.MIN_VALUE) {
                        Step1Outcome.Published(raceResult, handshakeSegment.readInt(ERRNO_SLOT_OFFSET))
                    } else {
                        Step1Outcome.Rescued(newFds.single())
                    }
                }
                Thread.sleep(1L)
            }
        }
    }

    private fun awaitPublishedAfterRescue(
        handshakeSlot: HandshakeSlot,
        handshake: TsyncHandshakeState,
        rescuedFd: Int,
        handshakeTimeoutMs: Long,
    ) {
        val handshakeSegment = handshakeSlot.segment
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(handshakeTimeoutMs)
        while (true) {
            handshake.failure.get()?.let { throw IllegalStateException("Step 1 NEW_LISTENER failed after rescue", it) }
            val published = handshakeSegment.readLongAcquire(RESULT_SLOT_OFFSET)
            if (published != Long.MIN_VALUE) {
                check(published == rescuedFd.toLong()) {
                    "Rescued seccomp listener fd=$rescuedFd did not match installer-published result=$published"
                }
                return
            }
            if (handshake.snapshot.isAborted) {
                handshake.failure.get()?.let { throw IllegalStateException("Step 1 handshake aborted after rescue", it) }
                error("Step 1 handshake aborted while awaiting publication of rescued listener fd=$rescuedFd")
            }
            check(System.nanoTime() < deadline) {
                "Timed out waiting for installer to publish rescued listener fd=$rescuedFd"
            }
            Thread.sleep(1L)
        }
    }

    internal fun detectGateWaitAbort(
        gateWord: Int,
        result: Long,
        command: HandshakeCommand,
    ): IllegalStateException? =
        if (gateWord == TestProfilerBpfFilter.HANDSHAKE_FUTEX_VAL &&
            result >= 0L &&
            command == HandshakeCommand.WAIT
        ) {
            IllegalStateException(
                "seccompNewListenerAndWaitGate exited prematurely while command=WAIT " +
                    "(gateWord=0x${gateWord.toUInt().toString(HEX_RADIX)}, result=$result); " +
                    "likely exceeded consecutive futex error threshold",
            )
        } else {
            null
        }

    private fun transferListenerAndAwaitAck(
        native: NativeEngine,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        handshake: TsyncHandshakeState,
    ) {
        var committed = false
        try {
            check(SupervisorSocketUtils.sendDescriptor(clientFd, listenerFd, native.networking)) {
                "Failed to send listenerFd via SCM_RIGHTS to TestSupervisorDaemonMain --fd3"
            }
            if (listenerFd.isLiveForIo()) listenerFd.close(native.fileSystem)
            TestProfilerHandshakeWire.awaitReadyAck(native, clientFd)
            val flags = native.raw.fcntl(clientFd, NativeConstants.F_GETFL, 0L).getOrThrow("fcntl(F_GETFL)")
            native.raw.fcntl(clientFd, NativeConstants.F_SETFL, flags or NativeConstants.O_NONBLOCK).getOrThrow("fcntl(F_SETFL, O_NONBLOCK)")
            committed = true
        } finally {
            if (!committed) {
                val _ = handshake.transitionCommand(HandshakeCommand.ABORT)
                if (listenerFd.isLiveForIo()) listenerFd.close(native.fileSystem)
            }
        }
    }
}
