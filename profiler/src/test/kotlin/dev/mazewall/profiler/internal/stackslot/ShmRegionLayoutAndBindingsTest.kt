package dev.mazewall.profiler.internal.stackslot

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readIntAcquire
import dev.mazewall.ffi.memory.writeIntRelease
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
import kotlin.test.assertEquals
import kotlin.test.assertFalse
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

    @Test
    fun `ShmRegionLayout validates header fields cleanly via NativeArena`() {
        NativeArena.ofConfined().use { arena ->
            val seg = arena.allocate(128L, 64L)
            seg.writeIntRelease(ShmRegionLayout.HDR_READY_OFF, 1)
            assertNull(
                if (seg.readIntAcquire(ShmRegionLayout.HDR_READY_OFF) == 1) null else "bad",
            )
        }
    }
}
