@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.internal.engine

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeDescriptorReceipt
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.ObservationCorrelation
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.SubprocessIoUringMode
import dev.mazewall.profiler.internal.stackslot.JvmtiStackSlotReader
import dev.mazewall.profiler.internal.stackslot.SlotBindingKind
import dev.mazewall.profiler.internal.stackslot.StackSlotSaturationStats
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class SubprocessProfileRunnerTest {
    private class FakeProcess : Process() {
        val destroyedForcibly = AtomicBoolean(false)

        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()

        override fun getInputStream(): InputStream = ByteArrayInputStream(ByteArray(0))

        override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))

        override fun waitFor(): Int = 0

        override fun exitValue(): Int = 0

        override fun destroy() {
            destroyedForcibly.set(true)
        }

        override fun destroyForcibly(): Process {
            destroyedForcibly.set(true)
            return this
        }
    }

    @Test
    fun `onCollectorFailure records failure and destroys child process forcibly`() {
        val failureRef = AtomicReference<Throwable?>(null)
        val process = FakeProcess()
        val processRef = AtomicReference<Process?>(process)
        val boom = IllegalStateException("collector crashed")

        SubprocessProfileRunner.onCollectorFailure(failureRef, processRef, boom)

        assertSame(boom, failureRef.get())
        assertTrue(process.destroyedForcibly.get(), "child process must be forcibly killed on collector failure")
    }

    @Test
    fun `resolveCollectionResult returns collector snapshotPartialResult on drain timeout`() {
        val engine = MockNativeEngine()
        engine.subprocess.onEventfd = { _, _ ->
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30, synthetic = true)))
        }
        val collector = SubprocessUserNotifCollector(engine, Arch.AMD64, maxObservations = 16, ioUringMode = SubprocessIoUringMode.DENY)
        val collectionRef = AtomicReference<SubprocessCollectionResult?>(null)

        try {
            val partial = SubprocessProfileRunner.resolveCollectionResult(collectionRef, collector, drainGraceExpired = true)
            assertFalse(partial.drainComplete)
            assertTrue(partial.observations.isEmpty())

            val finished =
                SubprocessCollectionResult(
                    observations = listOf(ProfileObservation.Syscall(ObservationCorrelation(1, Tid(1)), ObservationSource.USER_NOTIF, "OPENAT")),
                    droppedEvents = 0,
                    drainComplete = true,
                    deniedIoUringAttempts = 0,
                    truncatedByLimit = false,
                    warnings = emptyList(),
                )
            collectionRef.set(finished)
            assertEquals(finished, SubprocessProfileRunner.resolveCollectionResult(collectionRef, collector, drainGraceExpired = true))
        } finally {
            collector.retire()
        }
    }

    @Test
    fun `isBindingCompatibleWithSyscall and isPrimaryOperandCompatible reject NULL and enforce AT_FDCWD dirfd OPENAT2 and TBI bit63`() {
        val tbiPtr = 0xB400_007F_1234_5678uL.toLong() // bit 63 set (aarch64 TBI)
        val openCwd = notif(Syscall.OPENAT, NativeConstants.AT_FDCWD.toLong(), 0x1000L, 0L)
        val openDirfd = notif(Syscall.OPENAT, 7L, 0x2000L, 0L)
        val openat2Cwd = notif(Syscall.OPENAT2, NativeConstants.AT_FDCWD.toLong(), tbiPtr, 0x3000L, 24L)
        val openat2Dirfd = notif(Syscall.OPENAT2, 5L, tbiPtr, 0x3000L, 24L)
        val openNullPath = notif(Syscall.OPENAT, NativeConstants.AT_FDCWD.toLong(), 0L, 0L)
        val legacyOpenTbi = notif(Syscall.OPEN, tbiPtr, 0L)
        val legacyOpenNull = notif(Syscall.OPEN, 0L, 0L)

        assertTrue(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Open0, Syscall.OPEN, legacyOpenTbi))
        assertFalse(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Open0, Syscall.OPEN, legacyOpenNull))
        assertTrue(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Open0, Syscall.OPENAT, openCwd))
        assertFalse(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Open0, Syscall.OPENAT, openDirfd))
        assertTrue(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Open0, Syscall.OPENAT2, openat2Cwd))
        assertFalse(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Open0, Syscall.OPENAT2, openat2Dirfd))
        assertFalse(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Open0, Syscall.OPENAT, openNullPath))

        assertFalse(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Openat0, Syscall.OPEN, legacyOpenTbi))
        assertFalse(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Openat0, Syscall.OPENAT, openCwd))
        assertTrue(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Openat0, Syscall.OPENAT, openDirfd))
        assertFalse(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Openat0, Syscall.OPENAT2, openat2Cwd))
        assertTrue(SubprocessUserNotifCollector.isBindingCompatibleWithSyscall(SlotBindingKind.Openat0, Syscall.OPENAT2, openat2Dirfd))

        assertFalse(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Open0, 0L, Syscall.OPENAT, openCwd))
        assertFalse(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Openat0, 0L, Syscall.OPENAT, openDirfd))
        assertFalse(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Open0, 0L, Syscall.OPENAT2, openat2Cwd))
        assertFalse(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Openat0, 0L, Syscall.OPENAT2, openat2Dirfd))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Open0, 0x1000L, Syscall.OPENAT, openCwd))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Openat0, 0x2000L, Syscall.OPENAT, openDirfd))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Open0, tbiPtr, Syscall.OPENAT2, openat2Cwd))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Openat0, tbiPtr, Syscall.OPENAT2, openat2Dirfd))
        assertFalse(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Open0, 0x9999L, Syscall.OPENAT2, openat2Cwd))

        // NIO mutator primary_operand validation (non-at = arg 0; *at/*at2 = arg 1)
        val ptr = 0x7FFF_5555L
        val unlink = notif(Syscall.UNLINK, ptr)
        val unlinkat = notif(Syscall.UNLINKAT, NativeConstants.AT_FDCWD.toLong(), ptr, 0L)
        val mkdir = notif(Syscall.MKDIR, ptr, 0x1EDL)
        val mkdirat = notif(Syscall.MKDIRAT, 3L, ptr, 0x1EDL)
        val rmdir = notif(Syscall.RMDIR, ptr)
        val rename = notif(Syscall.RENAME, ptr, 0x8888L)
        val renameat = notif(Syscall.RENAMEAT, 3L, ptr, 4L, 0x8888L)
        val renameat2 = notif(Syscall.RENAMEAT2, 3L, ptr, 4L, 0x8888L, 0L)
        val chmod = notif(Syscall.CHMOD, ptr, 0x1A4L)
        val fchmodat = notif(Syscall.FCHMODAT, 3L, ptr, 0x1A4L)
        val fchmodat2 = notif(Syscall.FCHMODAT2, 3L, ptr, 0x1A4L, 0L)

        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Unlink0, ptr, Syscall.UNLINK, unlink))
        assertFalse(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Unlink0, 0L, Syscall.UNLINK, unlink))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Unlinkat0, ptr, Syscall.UNLINKAT, unlinkat))
        assertFalse(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Unlinkat0, 0x9999L, Syscall.UNLINKAT, unlinkat))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Mkdir0, ptr, Syscall.MKDIR, mkdir))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Mkdir0, ptr, Syscall.MKDIRAT, mkdirat))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Rmdir0, ptr, Syscall.RMDIR, rmdir))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Rmdir0, ptr, Syscall.UNLINKAT, unlinkat))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Rename0, ptr, Syscall.RENAME, rename))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Rename0, ptr, Syscall.RENAMEAT, renameat))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Renameat0, ptr, Syscall.RENAMEAT2, renameat2))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Chmod0, ptr, Syscall.CHMOD, chmod))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Chmod0, ptr, Syscall.FCHMODAT, fchmodat))
        assertTrue(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Chmod0, ptr, Syscall.FCHMODAT2, fchmodat2))
        assertFalse(SubprocessUserNotifCollector.isPrimaryOperandCompatible(SlotBindingKind.Chmod0, 0L, Syscall.FCHMODAT2, fchmodat2))
    }

    @Test
    fun `buildResult marks coverage incomplete and warns on saturation, torn reads, or missing bootstrap`() {
        val outcome =
            dev.mazewall.profiler.api.SandboxedProcessOutcome(
                exitCode = 0,
                timedOut = false,
                stdout = ByteArray(0),
                stderr = ByteArray(0),
                stdoutTruncated = false,
                stderrTruncated = false,
            )
        val baseOptions =
            dev.mazewall.profiler.api.SubprocessProfileOptions
                .defaults()
        val satResult =
            SubprocessProfileRunner.buildResult(
                outcome = outcome,
                options = baseOptions,
                collection =
                    SubprocessCollectionResult(
                        observations = emptyList(),
                        droppedEvents = 0,
                        drainComplete = true,
                        deniedIoUringAttempts = 0,
                        truncatedByLimit = false,
                        warnings = emptyList(),
                        saturationStats = StackSlotSaturationStats(slotOverflows = 1L),
                    ),
                timedOut = false,
                drainGraceExpired = false,
            )
        assertFalse(satResult.coverage.integrity.complete)

        val tornResult =
            SubprocessProfileRunner.buildResult(
                outcome = outcome,
                options = baseOptions,
                collection =
                    SubprocessCollectionResult(
                        observations = emptyList(),
                        droppedEvents = 0,
                        drainComplete = true,
                        deniedIoUringAttempts = 0,
                        truncatedByLimit = false,
                        warnings = emptyList(),
                        stackOriginCounts =
                            dev.mazewall.profiler.internal.stackslot
                                .StackSlotOriginCounts(tornOrUnavailable = 2),
                    ),
                timedOut = false,
                drainGraceExpired = false,
            )
        assertFalse(tornResult.coverage.integrity.complete)
        assertTrue(tornResult.coverage.warnings.any { it.contains("torn_or_unavailable=2") })

        val missingBootResult =
            SubprocessProfileRunner.buildResult(
                outcome = outcome,
                options =
                    dev.mazewall.profiler.api.SubprocessProfileOptions
                        .builder()
                        .jvmtiStackSlotAgent(Path.of("/tmp/fake-agent.so"))
                        .build(),
                collection =
                    SubprocessCollectionResult(
                        observations = emptyList(),
                        droppedEvents = 0,
                        drainComplete = true,
                        deniedIoUringAttempts = 0,
                        truncatedByLimit = false,
                        warnings = listOf("JVMTI stack-slot bootstrap file was never published; Java stack attribution unavailable"),
                    ),
                timedOut = false,
                drainGraceExpired = false,
            )
        assertFalse(missingBootResult.coverage.integrity.complete)
    }

    @Test
    fun `mergeSaturationStats retains monotonic maximum across live reads`() {
        val first = StackSlotSaturationStats(slotOverflows = 2, dictEntryOverflows = 0, dictStringOverflows = 5, truncatedFrames = 1)
        val second = StackSlotSaturationStats(slotOverflows = 1, dictEntryOverflows = 3, dictStringOverflows = 4, truncatedFrames = 2)
        val merged = SubprocessUserNotifCollector.mergeSaturationStats(first, second)
        assertEquals(StackSlotSaturationStats(slotOverflows = 2, dictEntryOverflows = 3, dictStringOverflows = 5, truncatedFrames = 2), merged)
        assertEquals(first, SubprocessUserNotifCollector.mergeSaturationStats(null, first))
    }

    @Test
    fun `collector latches saturation stats live before POLLHUP and exposes partial snapshot`() {
        val arch = Arch.AMD64
        val spawner = Tid(10)
        val child = Tid(20)
        val bootstrapBytes = buildSyntheticBootstrap(pid = child.value, maxSlots = 1, slotsAddr = 0x10_000L, dictAddr = 0x20_000L, tidsDirAddr = 0x200_000L)
        val emptyTidDir = ByteArray(JvmtiStackSlotReader.TID_DIR_HEADER_BYTES + Int.SIZE_BYTES)
        val dictHeader =
            ByteBuffer
                .allocate(JvmtiStackSlotReader.DICT_HEADER_BYTES)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(JvmtiStackSlotReader.DICT_SLOT_OVERFLOW_OFFSET, 4)
                .putInt(JvmtiStackSlotReader.DICT_ENTRY_OVERFLOW_OFFSET, 0)
                .putInt(JvmtiStackSlotReader.DICT_STRING_OVERFLOW_OFFSET, 0)
                .putInt(JvmtiStackSlotReader.DICT_TRUNCATED_FRAME_OFFSET, 2)
                .array()
        var traceeAlive = true
        val memReader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? = "/usr/bin/app"

                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? =
                    when {
                        traceeAlive && remoteAddr == 0x20_000L && len == JvmtiStackSlotReader.DICT_HEADER_BYTES -> dictHeader
                        traceeAlive && remoteAddr == 0x200_000L && len == emptyTidDir.size -> emptyTidDir
                        else -> null
                    }
            }
        val slotReader =
            JvmtiStackSlotReader(
                bootstrapPath = Path.of("/tmp/unused.mwss"),
                memoryReader = memReader,
                arch = arch,
                bootstrapBytesProvider = { JvmtiStackSlotReader.BootstrapReadOutcome.Bytes(bootstrapBytes) },
                starttimeProvider = { 12345L },
                taskExistsProvider = { _, _ -> traceeAlive },
            )
        slotReader.bindTargetProcess(child.value, 12345L)

        var execCallbackTid: Tid? = null
        val queue =
            ArrayDeque(
                listOf(
                    1L to Triple(child.value, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                    2L to
                        Triple(
                            child.value,
                            Syscall.OPENAT.numberFor(arch),
                            longArrayOf(NativeConstants.AT_FDCWD.toLong(), 0x200L, 0L, 0L, 0L, 0L),
                        ),
                ),
            )
        var current: Pair<Long, Triple<Int, Int, LongArray>>? = null
        val engine = MockNativeEngine()
        engine.subprocess.onEventfd = { _, _ ->
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30, synthetic = true)))
        }
        engine.onPoll = { fds, _, _ ->
            val pfd0 = PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE))
            current = queue.removeFirstOrNull()
            if (current != null) {
                pfd0.setRevents(NativeConstants.POLLIN)
            } else {
                traceeAlive = false
                pfd0.setRevents(NativeConstants.POLLHUP)
            }
            LinuxNative.SyscallResult.Success(1L)
        }
        engine.onIoctl = { _, req, seg ->
            if (req == NativeConstants.SECCOMP_IOCTL_NOTIF_RECV) {
                val data = current
                if (data == null) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                } else {
                    seg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, data.first)
                    seg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, data.second.first)
                    seg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, data.second.second)
                    for (i in 0..5) {
                        seg.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + i * 8L, data.second.third[i])
                    }
                    LinuxNative.SyscallResult.Success(0L)
                }
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        val collector =
            SubprocessUserNotifCollector(
                engine = engine,
                arch = arch,
                maxObservations = 16,
                ioUringMode = SubprocessIoUringMode.DENY,
                memoryReader = memReader,
                stackSlotReader = slotReader,
                onInitialChildExec = { tid -> execCallbackTid = tid },
            )
        val listenerFd = NativeDescriptorReceipt.acquired(25, synthetic = true).consume(FileDescriptorRole.SeccompNotif)
        val result = collector.collect(listenerFd, spawner)
        val partial = collector.snapshotPartialResult(drainComplete = false)

        assertEquals(child, execCallbackTid)
        assertEquals(StackSlotSaturationStats(slotOverflows = 4L, truncatedFrames = 2L), result.saturationStats)
        assertTrue(result.warnings.any { it.contains("slot_overflows:4") && it.contains("truncated_frames:2") })
        assertFalse(partial.drainComplete)
        assertEquals(result.observations.size, partial.observations.size)
        assertTrue(partial.warnings.any { it.contains("slot_overflows:4") })
    }

    @Test
    fun `StackSlotSession bindByPid retries after null starttime and short-circuits once non-null`() {
        val memReader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? = null
            }
        var currentStarttime: Long? = null
        val reader =
            JvmtiStackSlotReader(
                bootstrapPath = Path.of("/tmp/unused.mwss"),
                memoryReader = memReader,
                arch = Arch.AMD64,
                bootstrapBytesProvider = { JvmtiStackSlotReader.BootstrapReadOutcome.Bytes(buildSyntheticBootstrap(42, 1, 0x1000L, 0x2000L, 0x200_000L)) },
                starttimeProvider = { currentStarttime },
                taskExistsProvider = { _, _ -> true },
            )
        val session = SubprocessProfileRunner.StackSlotSession(reader, lineResolver = null)

        session.bindByPid(42) { null }
        val afterNullBind = NativeArena.ofConfined().use { with(it) { reader.read(Tid(42)) } }
        assertTrue(afterNullBind is dev.mazewall.profiler.internal.stackslot.StackSlotReadResult.TornOrUnavailable)

        var providerCalls = 0
        currentStarttime = 777L
        session.bindByPid(42) {
            providerCalls++
            777L
        }
        assertEquals(1, providerCalls)
        session.bindByPid(42) {
            providerCalls++
            999L
        }
        assertEquals(1, providerCalls, "non-null starttime binding must short-circuit subsequent calls")
    }

    @Test
    fun `collector warns when JVMTI bootstrap file was pending and never published`() {
        val arch = Arch.AMD64
        val spawner = Tid(10)
        val child = Tid(20)
        val memReader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? = "/usr/bin/app"

                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? = null
            }
        val slotReader =
            JvmtiStackSlotReader(
                bootstrapPath = Path.of("/tmp/never-published.mwss"),
                memoryReader = memReader,
                arch = arch,
                bootstrapBytesProvider = { JvmtiStackSlotReader.BootstrapReadOutcome.Pending },
                starttimeProvider = { 12345L },
                taskExistsProvider = { _, _ -> true },
            )
        slotReader.bindTargetProcess(child.value, 12345L)

        val queue =
            ArrayDeque(
                listOf(
                    1L to Triple(child.value, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                    2L to
                        Triple(
                            child.value,
                            Syscall.OPENAT.numberFor(arch),
                            longArrayOf(NativeConstants.AT_FDCWD.toLong(), 0x200L, 0L, 0L, 0L, 0L),
                        ),
                ),
            )
        var current: Pair<Long, Triple<Int, Int, LongArray>>? = null
        val engine = MockNativeEngine()
        engine.subprocess.onEventfd = { _, _ ->
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30, synthetic = true)))
        }
        engine.onPoll = { fds, _, _ ->
            val pfd0 = PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE))
            current = queue.removeFirstOrNull()
            if (current != null) {
                pfd0.setRevents(NativeConstants.POLLIN)
            } else {
                pfd0.setRevents(NativeConstants.POLLHUP)
            }
            LinuxNative.SyscallResult.Success(1L)
        }
        engine.onIoctl = { _, req, seg ->
            if (req == NativeConstants.SECCOMP_IOCTL_NOTIF_RECV) {
                val data = current
                if (data == null) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                } else {
                    seg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, data.first)
                    seg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, data.second.first)
                    seg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, data.second.second)
                    for (i in 0..5) {
                        seg.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + i * 8L, data.second.third[i])
                    }
                    LinuxNative.SyscallResult.Success(0L)
                }
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        val collector =
            SubprocessUserNotifCollector(
                engine = engine,
                arch = arch,
                maxObservations = 16,
                ioUringMode = SubprocessIoUringMode.DENY,
                memoryReader = memReader,
                stackSlotReader = slotReader,
            )
        val listenerFd = NativeDescriptorReceipt.acquired(25, synthetic = true).consume(FileDescriptorRole.SeccompNotif)
        val result = collector.collect(listenerFd, spawner)

        assertFalse(slotReader.wasBootstrapLoaded())
        assertTrue(slotReader.bootstrapPendingCount() > 0)
        assertTrue(
            result.warnings.contains("JVMTI stack-slot bootstrap file was never published; Java stack attribution unavailable"),
            "expected missing bootstrap warning, got: ${result.warnings}",
        )
    }

    private fun notif(
        syscall: Syscall,
        vararg args: Long,
    ): SeccompNotification {
        val padded = LongArray(6)
        args.copyInto(padded, endIndex = minOf(args.size, 6))
        return SeccompNotification(
            id = 1L,
            pid = 20,
            arch = Arch.AMD64.audit,
            nr = syscall.numberFor(Arch.AMD64),
            args = padded,
        )
    }

    private fun buildSyntheticBootstrap(
        pid: Int,
        maxSlots: Int,
        slotsAddr: Long,
        dictAddr: Long,
        tidsDirAddr: Long,
    ): ByteArray {
        val buf = ByteBuffer.allocate(JvmtiStackSlotReader.BOOTSTRAP_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0, JvmtiStackSlotReader.BOOTSTRAP_MAGIC)
        buf.putInt(4, JvmtiStackSlotReader.BOOTSTRAP_VERSION)
        buf.putInt(8, pid)
        buf.putInt(12, maxSlots)
        buf.putLong(16, slotsAddr)
        buf.putLong(24, dictAddr)
        buf.putInt(32, JvmtiStackSlotReader.SLOT_BYTES)
        buf.putInt(36, JvmtiStackSlotReader.DICT_TOTAL_BYTES)
        buf.putLong(40, 1L)
        buf.putLong(48, tidsDirAddr)
        buf.putLong(56, 0L)
        return buf.array()
    }

    @Test
    fun `StreamCaptureState append and snapshot are race-free across concurrent access`() {
        val maxBytes = 4_096
        val byteMod = 256
        val maxChunkBytes = 128
        val totalToWrite = maxBytes * 3
        val state = SubprocessProfileRunner.StreamCaptureState()
        val start = java.util.concurrent.CountDownLatch(1)
        val writerDone = AtomicBoolean(false)
        val writerFailure = AtomicReference<Throwable?>(null)

        val writer =
            Thread
                .ofPlatform()
                .daemon(true)
                .name("stream-capture-writer")
                .start {
                    try {
                        start.await()
                        var written = 0
                        var chunkSize = 1
                        while (written < totalToWrite) {
                            val n = minOf(chunkSize, totalToWrite - written)
                            val chunk = ByteArray(n) { i -> ((written + i) % byteMod).toByte() }
                            state.append(chunk, n, maxBytes)
                            written += n
                            chunkSize = (chunkSize % maxChunkBytes) + 1
                        }
                    } catch (t: Error) {
                        writerFailure.set(t)
                        throw t
                    } catch (t: Exception) {
                        writerFailure.set(t)
                    } finally {
                        writerDone.set(true)
                    }
                }

        start.countDown()
        var snapshots = 0
        while (!writerDone.get() || snapshots == 0) {
            assertSnapshotInvariants(state.snapshot(), maxBytes, byteMod)
            snapshots++
        }
        writer.join(5_000L)
        assertTrue(!writer.isAlive)
        org.junit.jupiter.api.Assertions
            .assertNull(writerFailure.get())

        val finalSnap = state.snapshot()
        assertSnapshotInvariants(finalSnap, maxBytes, byteMod)
        assertEquals(maxBytes, finalSnap.bytes.size)
        assertTrue(finalSnap.truncated)
    }

    private fun assertSnapshotInvariants(
        snap: SubprocessProfileRunner.StreamCaptureSnapshot,
        maxBytes: Int,
        byteMod: Int,
    ) {
        assertTrue(snap.bytes.size <= maxBytes, "Snapshot exceeded maxBytes: ${snap.bytes.size} > $maxBytes")
        if (snap.truncated) {
            assertEquals(maxBytes, snap.bytes.size, "Truncated snapshot must be full length")
        }
        for (i in snap.bytes.indices) {
            assertEquals((i % byteMod).toByte(), snap.bytes[i], "Byte mismatch at index $i")
        }
    }
}
