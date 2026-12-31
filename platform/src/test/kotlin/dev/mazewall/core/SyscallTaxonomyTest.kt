package dev.mazewall.core

import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.platform.syscall.SyscallFamily
import dev.mazewall.platform.syscall.SyscallGroups
import dev.mazewall.platform.syscall.SyscallTaxonomy
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SyscallTaxonomyTest {
    @Test
    fun `every Syscall entry maps to a factual SyscallFamily`() {
        for (syscall in Syscall.entries) {
            val family = SyscallTaxonomy.familyOf(syscall)
            assertNotNull(family, "Missing family for $syscall")
        }
        assertEquals(
            setOf(Syscall.IO_URING_SETUP, Syscall.IO_URING_ENTER, Syscall.IO_URING_REGISTER),
            SyscallGroups.IO_URING,
        )
        assertEquals(
            setOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2),
            SyscallGroups.FS_OPEN,
        )
        assertTrue(Syscall.CREAT in SyscallGroups.FS_MUTATE_PATH)
        assertTrue(Syscall.FTRUNCATE in SyscallGroups.FS_MUTATE_ALL)
        assertFalse(Syscall.FTRUNCATE in SyscallGroups.FS_MUTATE_PATH)
        assertTrue(Syscall.CONNECT in SyscallGroups.NETWORK_ALL)
        assertTrue(Syscall.EXECVE in SyscallGroups.PROCESS_EXEC)
        assertTrue(Syscall.CLONE in SyscallGroups.PROCESS_FORK)
        assertTrue(Syscall.FUTEX in SyscallGroups.JVM_CRITICAL)
        assertTrue(SyscallGroups.NETWORK_ALL.all { SyscallTaxonomy.familyOf(it) in setOf(SyscallFamily.NETWORK_CONTROL, SyscallFamily.NETWORK_DATA) })
        assertTrue(SyscallGroups.PROCESS_EXEC.all { SyscallTaxonomy.familyOf(it) == SyscallFamily.PROCESS_EXEC })
        assertTrue(SyscallGroups.PROCESS_FORK.all { SyscallTaxonomy.familyOf(it) == SyscallFamily.PROCESS_FORK })
        assertEquals(SyscallFamily.IO_URING, SyscallTaxonomy.familyOf(Syscall.IO_URING_REGISTER))

        assertTrue(SyscallGroups.METADATA_MUTATION.isNotEmpty())
        assertTrue(SyscallGroups.SYSV_IPC.isNotEmpty())
        assertTrue(SyscallGroups.POSIX_MQ.isNotEmpty())
        assertTrue(SyscallGroups.KERNEL_SURFACE_AND_MOUNT.isNotEmpty())
        assertEquals(SyscallGroups.SYSV_IPC + SyscallGroups.POSIX_MQ, SyscallGroups.IPC_ALL)
        assertEquals(
            SyscallGroups.METADATA_MUTATION + SyscallGroups.IPC_ALL + SyscallGroups.KERNEL_SURFACE_AND_MOUNT,
            SyscallGroups.EXTRA_HARDENING_ALL,
        )
        assertTrue(
            SyscallGroups.METADATA_MUTATION.all {
                SyscallTaxonomy.familyOf(it) in setOf(SyscallFamily.FS_MUTATE_PATH, SyscallFamily.FS_MUTATE_FD)
            },
        )
        assertTrue(SyscallGroups.IPC_ALL.all { SyscallTaxonomy.familyOf(it) == SyscallFamily.IPC_SIGNAL })
        assertTrue(SyscallGroups.KERNEL_SURFACE_AND_MOUNT.all { SyscallTaxonomy.familyOf(it) == SyscallFamily.KERNEL_ABUSE })
        assertEquals(
            listOf(0, 133, 472),
            SyscallGroups.numbersFor(Arch.AMD64, listOf(Syscall.READ, Syscall.MKNOD, Syscall.FCHROOT)),
        )
        assertEquals(
            listOf(33),
            SyscallGroups.numbersFor(Arch.AARCH64, listOf(Syscall.MKNOD, Syscall.MKNODAT)),
        )
    }

    @Test
    fun `isSimpleDescriptorCreatingSyscall rejects sentinels and detects creat`() {
        for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
            assertFalse(arch.isSimpleDescriptorCreatingSyscall(-1L))
            assertFalse(arch.isSimpleDescriptorCreatingSyscall(Long.MIN_VALUE))
            assertFalse(arch.isSimpleDescriptorCreatingSyscall(1L shl 32))
            if (arch[Syscall.CREAT] >= 0) {
                assertTrue(arch.isSimpleDescriptorCreatingSyscall(arch[Syscall.CREAT].toLong()))
            }
            if (arch[Syscall.OPENAT] >= 0) {
                assertTrue(arch.isSimpleDescriptorCreatingSyscall(arch[Syscall.OPENAT].toLong()))
            }
            if (arch[Syscall.GETPID] >= 0) {
                assertFalse(arch.isSimpleDescriptorCreatingSyscall(arch[Syscall.GETPID].toLong()))
            }
        }
    }
}
