package dev.mazewall.profiler.internal.stackslot

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeIntRelease
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.memory.writeLongRelease
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.UnattributedEventOrigin
import dev.mazewall.profiler.api.UnattributedSyscallEvent
import dev.mazewall.profiler.internal.engine.StackSlotBindingCompatibility
import org.junit.jupiter.api.Test
import java.lang.foreign.Arena
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ShmRegionLayoutAndBindingsTest {
    private fun fakeNotif(
        syscall: Syscall,
        args: LongArray = LongArray(6),
    ): SeccompNotification {
        val arch = Arch.current()
        return SeccompNotification(id = 1L, pid = 1234, arch = 0, nr = syscall.numberFor(arch), args = args)
    }

    @Test
    fun `ShmRegionLayout offsets match ABI v4 page-aligned contract`() {
        assertEquals(0L, ShmRegionLayout.HEADER_OFF)
        assertEquals(4096L, ShmRegionLayout.TIDS_DIR_OFF)
        assertEquals(24576L, ShmRegionLayout.SLOTS_OFF)
        assertEquals(4_481_024L, ShmRegionLayout.DICT_HDR_OFF)
        assertEquals(4_485_120L, ShmRegionLayout.DICT_ENTRIES_OFF)
        assertEquals(6_057_984L, ShmRegionLayout.DICT_STRINGS_OFF)
        assertEquals(22_835_200L, ShmRegionLayout.TOTAL_BYTES)
        assertEquals(0L, ShmRegionLayout.TIDS_DIR_OFF % ShmRegionLayout.PAGE_SIZE)
        assertEquals(0L, ShmRegionLayout.SLOTS_OFF % ShmRegionLayout.PAGE_SIZE)
        assertEquals(0L, ShmRegionLayout.DICT_HDR_OFF % ShmRegionLayout.PAGE_SIZE)
        assertEquals(0L, ShmRegionLayout.DICT_ENTRIES_OFF % ShmRegionLayout.PAGE_SIZE)
        assertEquals(0L, ShmRegionLayout.DICT_STRINGS_OFF % ShmRegionLayout.PAGE_SIZE)
        assertEquals(0L, ShmRegionLayout.TOTAL_BYTES % ShmRegionLayout.PAGE_SIZE)
    }

    @Test
    fun `validateHeader rejects unready or tampered header`() {
        Arena.ofConfined().use { arena ->
            val raw = arena.allocate(64L + 64L, 64L)
            val seg =
                dev.mazewall.ffi.memory
                    .ConfinedSegment(raw)
            // Wrong total size
            assertNotNull(ShmRegionLayout.validateHeader(seg, expectedPid = 42))
        }
    }

    @Test
    fun `new JDK 25 bindings decode and validate compatibility including SYMLINKAT args0 and FD primaryOperand0`() {
        val cases =
            listOf(
                Triple(SlotBindingKind.RAW_LINK0, SlotBindingKind.Link0, Syscall.LINKAT),
                Triple(SlotBindingKind.RAW_SYMLINK0, SlotBindingKind.Symlink0, Syscall.SYMLINKAT),
                Triple(SlotBindingKind.RAW_CHOWN0, SlotBindingKind.Chown0, Syscall.FCHOWNAT),
                Triple(SlotBindingKind.RAW_LCHOWN0, SlotBindingKind.Lchown0, Syscall.FCHOWNAT),
                Triple(SlotBindingKind.RAW_FCHOWN0, SlotBindingKind.Fchown0, Syscall.FCHOWN),
                Triple(SlotBindingKind.RAW_FCHMOD0, SlotBindingKind.Fchmod0, Syscall.FCHMOD),
                Triple(SlotBindingKind.RAW_FCHMODAT0, SlotBindingKind.Fchmodat0, Syscall.FCHMODAT2),
                Triple(SlotBindingKind.RAW_FUTIMENS0, SlotBindingKind.Futimens0, Syscall.UTIMENSAT),
                Triple(SlotBindingKind.RAW_UTIMENSAT0, SlotBindingKind.Utimensat0, Syscall.UTIMENSAT),
                Triple(SlotBindingKind.RAW_TRUNCATE0, SlotBindingKind.Truncate0, Syscall.FTRUNCATE),
                Triple(SlotBindingKind.RAW_NET_SOCKET0, SlotBindingKind.NetSocket0, Syscall.SOCKET),
                Triple(SlotBindingKind.RAW_UNIX_DOMAIN_SOCKET0, SlotBindingKind.UnixDomainSocket0, Syscall.SOCKET),
                Triple(SlotBindingKind.RAW_RAF_SET_LENGTH0, SlotBindingKind.RafSetLength0, Syscall.FTRUNCATE),
                Triple(SlotBindingKind.RAW_UFS_CREATE_FILE_EXCLUSIVELY0, SlotBindingKind.UfsCreateFileExclusively0, Syscall.OPENAT),
                Triple(SlotBindingKind.RAW_UFS_DELETE0, SlotBindingKind.UfsDelete0, Syscall.UNLINKAT),
                Triple(SlotBindingKind.RAW_UFS_CREATE_DIRECTORY0, SlotBindingKind.UfsCreateDirectory0, Syscall.MKDIRAT),
                Triple(SlotBindingKind.RAW_UFS_RENAME0, SlotBindingKind.UfsRename0, Syscall.RENAMEAT2),
                Triple(SlotBindingKind.RAW_UFS_SET_PERMISSION0, SlotBindingKind.UfsSetPermission0, Syscall.FCHMODAT2),
                Triple(SlotBindingKind.RAW_UFS_SET_LAST_MODIFIED_TIME0, SlotBindingKind.UfsSetLastModifiedTime0, Syscall.UTIMENSAT),
                Triple(SlotBindingKind.RAW_UFS_SET_READ_ONLY0, SlotBindingKind.UfsSetReadOnly0, Syscall.FCHMODAT2),
            )
        for ((raw, expectedKind, syscall) in cases) {
            assertEquals(expectedKind, SlotBindingKind.fromRaw(raw))
            assertTrue(
                StackSlotBindingCompatibility.isBindingCompatibleWithSyscall(expectedKind, syscall, fakeNotif(syscall)),
                "Expected $expectedKind to be compatible with $syscall",
            )
        }

        // SYMLINKAT target pointer is in args[0], NOT args[1]!
        val symlinkNotif = fakeNotif(Syscall.SYMLINKAT, longArrayOf(0xCAFE_BABEL, -100L, 0xDEAD_BEEFL, 0L, 0L, 0L))
        assertTrue(StackSlotBindingCompatibility.isPrimaryOperandCompatible(SlotBindingKind.Symlink0, 0xCAFE_BABEL, Syscall.SYMLINKAT, symlinkNotif))
        assertFalse(StackSlotBindingCompatibility.isPrimaryOperandCompatible(SlotBindingKind.Symlink0, 0xDEAD_BEEFL, Syscall.SYMLINKAT, symlinkNotif))

        // FD-based and libjava.so instance bindings accept primary_operand = 0.
        for (kind in listOf(
            SlotBindingKind.Fchown0,
            SlotBindingKind.Fchmod0,
            SlotBindingKind.Futimens0,
            SlotBindingKind.Truncate0,
            SlotBindingKind.NetSocket0,
            SlotBindingKind.UnixDomainSocket0,
            SlotBindingKind.RafSetLength0,
            SlotBindingKind.UfsCreateFileExclusively0,
            SlotBindingKind.UfsDelete0,
            SlotBindingKind.UfsCreateDirectory0,
            SlotBindingKind.UfsRename0,
            SlotBindingKind.UfsSetPermission0,
            SlotBindingKind.UfsSetLastModifiedTime0,
            SlotBindingKind.UfsSetReadOnly0,
        )) {
            assertTrue(StackSlotBindingCompatibility.isPrimaryOperandCompatible(kind, 0L, Syscall.FCHMOD, fakeNotif(Syscall.FCHMOD)))
        }
    }

    @Test
    fun `BillOfBehavior unattributedEvents omitted in JSON when empty and round-trips when populated`() {
        val env = ProfileEnvironment(kernelRelease = "6.12", ebpfLoad = dev.mazewall.profiler.api.EbpfLoad.Available, landlockAbi = 5)
        val emptyCov =
            ProfilingCoverage.inferSubprocess(
                strategyReason = "test",
                observations = emptyList(),
                droppedEvents = 0,
                drainComplete = true,
                environment = env,
            )
        val emptyDoc = ProfileDocument.from(ProfilingResult(Unit, BillOfBehavior.EMPTY, emptyCov))
        val emptyJson = emptyDoc.toJson()
        assertFalse(emptyJson.contains("unattributedEvents"), "empty unattributedEvents must be omitted from JSON")
        assertTrue(
            ProfileDocument
                .fromJson(emptyJson)
                .behavior.unattributedEvents
                .isEmpty(),
        )

        val populatedEvents =
            listOf(
                UnattributedSyscallEvent("OPENAT", UnattributedEventOrigin.UNKNOWN, "/etc/hosts", null),
                UnattributedSyscallEvent("CONNECT", UnattributedEventOrigin.VIRTUAL_THREAD_UNSUPPORTED, null, null),
                UnattributedSyscallEvent("FCHMOD", UnattributedEventOrigin.TORN_OR_UNAVAILABLE, "/tmp/x", "seqlock torn"),
                UnattributedSyscallEvent("SYMLINKAT", UnattributedEventOrigin.AUXILIARY_MISMATCH, "/tmp/y", "binding=Open0"),
            )
        val populatedBob = BillOfBehavior.EMPTY.copy(unattributedEvents = populatedEvents)
        val populatedDoc = ProfileDocument.from(ProfilingResult(Unit, populatedBob, emptyCov))
        val populatedJson = populatedDoc.toJson()
        assertTrue(populatedJson.contains("unattributedEvents"))
        val decoded = ProfileDocument.fromJson(populatedJson)
        assertEquals(populatedEvents, decoded.behavior.unattributedEvents)
    }

    private fun writeValidHeader(
        seg: ManagedSegment,
        pid: Int = 1234,
        ready: Int = 1,
    ) {
        seg.writeInt(ShmRegionLayout.HDR_MAGIC_OFF, ShmRegionLayout.MAGIC)
        seg.writeInt(ShmRegionLayout.HDR_VERSION_OFF, ShmRegionLayout.VERSION)
        seg.writeLong(ShmRegionLayout.HDR_TOTAL_BYTES_OFF, ShmRegionLayout.TOTAL_BYTES)
        seg.writeInt(ShmRegionLayout.HDR_MAX_SLOTS_OFF, ShmRegionLayout.MAX_SLOTS)
        seg.writeInt(ShmRegionLayout.HDR_MAX_DICT_ENTRIES_OFF, ShmRegionLayout.MAX_DICT_ENTRIES)
        seg.writeInt(ShmRegionLayout.HDR_MAX_DICT_STRING_BYTES_OFF, ShmRegionLayout.MAX_DICT_STRING_BYTES.toInt())
        seg.writeInt(ShmRegionLayout.HDR_TIDS_DIR_OFF, ShmRegionLayout.TIDS_DIR_OFF.toInt())
        seg.writeInt(ShmRegionLayout.HDR_SLOTS_OFF, ShmRegionLayout.SLOTS_OFF.toInt())
        seg.writeInt(ShmRegionLayout.HDR_DICT_HDR_OFF, ShmRegionLayout.DICT_HDR_OFF.toInt())
        seg.writeInt(ShmRegionLayout.HDR_DICT_ENTRIES_OFF, ShmRegionLayout.DICT_ENTRIES_OFF.toInt())
        seg.writeInt(ShmRegionLayout.HDR_DICT_STRINGS_OFF, ShmRegionLayout.DICT_STRINGS_OFF.toInt())
        seg.writeInt(ShmRegionLayout.HDR_SLOT_STRIDE_OFF, ShmRegionLayout.SLOT_STRIDE)
        seg.writeInt(ShmRegionLayout.HDR_DICT_ENTRY_STRIDE_OFF, ShmRegionLayout.DICT_ENTRY_STRIDE)
        seg.writeLong(ShmRegionLayout.HDR_RESERVED0_OFF, 0L)
        seg.writeInt(ShmRegionLayout.HDR_PID_OFF, pid)
        seg.writeIntRelease(ShmRegionLayout.HDR_READY_OFF, ready)
    }

    private fun writeDictEntry(
        seg: ManagedSegment,
        id: Int,
        owner: String,
        name: String,
        desc: String,
        stringOff: Int,
    ): Int {
        val ownerBytes = owner.toByteArray(StandardCharsets.UTF_8)
        val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
        val descBytes = desc.toByteArray(StandardCharsets.UTF_8)
        var cursor = stringOff
        ManagedSegment.copy(ownerBytes, 0, seg, ShmRegionLayout.DICT_STRINGS_OFF + cursor.toLong(), ownerBytes.size)
        val ownerOff = cursor
        cursor += ownerBytes.size
        ManagedSegment.copy(nameBytes, 0, seg, ShmRegionLayout.DICT_STRINGS_OFF + cursor.toLong(), nameBytes.size)
        val nameOff = cursor
        cursor += nameBytes.size
        ManagedSegment.copy(descBytes, 0, seg, ShmRegionLayout.DICT_STRINGS_OFF + cursor.toLong(), descBytes.size)
        val descOff = cursor
        cursor += descBytes.size

        val entryOff = ShmRegionLayout.DICT_ENTRIES_OFF + id.toLong() * ShmRegionLayout.DICT_ENTRY_STRIDE.toLong()
        seg.writeInt(entryOff + 0L, ownerOff)
        seg.writeInt(entryOff + 4L, ownerBytes.size and 0xFFFF)
        seg.writeInt(entryOff + 8L, nameOff)
        seg.writeInt(entryOff + 12L, (nameBytes.size and 0xFFFF) or ((descBytes.size and 0xFFFF) shl 16))
        seg.writeInt(entryOff + 16L, descOff)
        seg.writeIntRelease(ShmRegionLayout.DICT_HDR_OFF + JvmtiStackSlotReader.DICT_STRING_BYTES_USED_OFFSET, cursor)
        seg.writeIntRelease(ShmRegionLayout.DICT_HDR_OFF + JvmtiStackSlotReader.DICT_ENTRY_COUNT_OFFSET, id + 1)
        return cursor
    }

    @Test
    fun `ShmRegionLayout validates complete header and rejects tampering`() {
        NativeArena.ofConfined().use { arena ->
            val seg = arena.allocate(ShmRegionLayout.TOTAL_BYTES, 64L)
            writeValidHeader(seg, pid = 1234, ready = 1)
            assertNull(ShmRegionLayout.validateHeader(seg, expectedPid = 1234))
            assertNotNull(ShmRegionLayout.validateHeader(seg, expectedPid = 9999))

            seg.writeIntRelease(ShmRegionLayout.HDR_READY_OFF, 0)
            assertNotNull(ShmRegionLayout.validateHeader(seg, expectedPid = 1234))
            seg.writeIntRelease(ShmRegionLayout.HDR_READY_OFF, 1)

            seg.writeInt(ShmRegionLayout.HDR_PID_OFF, 0)
            assertNotNull(ShmRegionLayout.validateHeader(seg, expectedPid = null))
            seg.writeInt(ShmRegionLayout.HDR_PID_OFF, 1234)

            seg.writeInt(ShmRegionLayout.HDR_MAGIC_OFF, 0)
            assertNotNull(ShmRegionLayout.validateHeader(seg, expectedPid = 1234))
            writeValidHeader(seg, pid = 1234, ready = 1)

            seg.writeInt(ShmRegionLayout.HDR_DICT_STRINGS_OFF, 123)
            assertNotNull(ShmRegionLayout.validateHeader(seg, expectedPid = 1234))
        }
    }

    @Test
    fun `ShmSlotReader decodes captured slot, caches dict entries, handles virtual thread and odd seq, and reads saturation stats`() {
        NativeArena.ofConfined().use { arena ->
            val seg = arena.allocate(ShmRegionLayout.TOTAL_BYTES, 64L)
            val cache = ConcurrentHashMap<Int, Int>()
            val reader = ShmSlotReader({ seg }, cache)
            var pending = 0

            // Pending before ready=1
            assertEquals(StackSlotReadResult.Unknown, reader.read(Tid(77), 1234) { pending++ })
            assertEquals(1, pending)
            assertNull(reader.readFinalSaturationStats())

            // Valid header + dict entry + saturation stats
            writeValidHeader(seg, pid = 1234, ready = 1)
            writeDictEntry(seg, id = 0, owner = "Lcom/example/App;", name = "openFile", desc = "()V", stringOff = 0)
            seg.writeInt(ShmRegionLayout.DICT_HDR_OFF + JvmtiStackSlotReader.DICT_SLOT_OVERFLOW_OFFSET, 2)
            seg.writeInt(ShmRegionLayout.DICT_HDR_OFF + JvmtiStackSlotReader.DICT_TRUNCATED_FRAME_OFFSET, 5)

            // Unknown tid when high_water_slot == 0
            assertEquals(StackSlotReadResult.Unknown, reader.read(Tid(77), 1234) {})

            // Publish captured slot for tid 77 at index 0
            seg.writeInt(ShmRegionLayout.TIDS_DIR_OFF + JvmtiStackSlotReader.TID_DIR_HIGH_WATER_OFFSET, 1)
            seg.writeIntRelease(ShmRegionLayout.TIDS_DIR_OFF + JvmtiStackSlotReader.TID_DIR_TIDS_OFFSET, 77)
            val slotOff = ShmRegionLayout.SLOTS_OFF
            seg.writeLongRelease(slotOff + JvmtiStackSlotReader.SLOT_SEQ_OFFSET, 2L)
            seg.writeIntRelease(slotOff + JvmtiStackSlotReader.SLOT_TID_OFFSET, 77)
            seg.writeInt(slotOff + JvmtiStackSlotReader.SLOT_FLAGS_OFFSET, JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE)
            seg.writeLong(slotOff + JvmtiStackSlotReader.SLOT_INVOCATION_ID_OFFSET, 9L)
            seg.writeLong(slotOff + JvmtiStackSlotReader.SLOT_PRIMARY_OPERAND_OFFSET, 0x1234L)
            seg.writeInt(slotOff + JvmtiStackSlotReader.SLOT_BINDING_KIND_OFFSET, SlotBindingKind.RAW_SYMLINK0)
            seg.writeInt(slotOff + JvmtiStackSlotReader.SLOT_DEPTH_OFFSET, 1)
            seg.writeInt(slotOff + JvmtiStackSlotReader.SLOT_FRAMES_OFFSET, 0)
            seg.writeInt(slotOff + JvmtiStackSlotReader.SLOT_FRAMES_OFFSET + 4L, 12)

            val captured = assertIs<StackSlotReadResult.Captured>(reader.read(Tid(77), 1234) {})
            assertEquals(9L, captured.invocationId)
            assertEquals(SlotBindingKind.Symlink0, captured.bindingKind)
            assertEquals(0x1234L, captured.primaryOperand)
            assertEquals(1, captured.frames.size)
            assertEquals("com.example.App", captured.frames[0].owner)
            assertEquals("openFile", captured.frames[0].name)
            assertEquals(12, captured.frames[0].bci)

            // Second read hits cached slot index and cached dict entry
            assertIs<StackSlotReadResult.Captured>(reader.read(Tid(77), 1234) {})

            // Virtual thread flag returns VirtualThreadUnsupported
            seg.writeInt(
                slotOff + JvmtiStackSlotReader.SLOT_FLAGS_OFFSET,
                JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE or JvmtiStackSlotReader.MW_SLOT_FLAG_VIRTUAL_THREAD,
            )
            assertEquals(StackSlotReadResult.VirtualThreadUnsupported, reader.read(Tid(77), 1234) {})

            // Capture failed flag returns TornOrUnavailable
            seg.writeInt(
                slotOff + JvmtiStackSlotReader.SLOT_FLAGS_OFFSET,
                JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE or JvmtiStackSlotReader.MW_SLOT_FLAG_CAPTURE_FAILED,
            )
            assertIs<StackSlotReadResult.TornOrUnavailable>(reader.read(Tid(77), 1234) {})

            // Odd seqlock retries and returns TornOrUnavailable
            seg.writeLongRelease(slotOff + JvmtiStackSlotReader.SLOT_SEQ_OFFSET, 3L)
            assertIs<StackSlotReadResult.TornOrUnavailable>(reader.read(Tid(77), 1234) {})

            // Saturation stats read cleanly
            val stats = assertNotNull(reader.readFinalSaturationStats())
            assertEquals(2L, stats.slotOverflows)
            assertEquals(5L, stats.truncatedFrames)
        }
    }
}
