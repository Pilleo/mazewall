package io.mazewall.core

import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.platform.syscall.SyscallFamily
import io.mazewall.platform.syscall.SyscallGroups
import io.mazewall.platform.syscall.SyscallTaxonomy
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
    }

    @Test
    fun `isSimpleDescriptorCreatingSyscall rejects sentinels and detects creat`() {
        for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
            assertFalse(arch.isSimpleDescriptorCreatingSyscall(-1L))
            assertFalse(arch.isSimpleDescriptorCreatingSyscall(Long.MIN_VALUE))
            assertFalse(arch.isSimpleDescriptorCreatingSyscall(1L shl 32))
            if (arch.creat >= 0) {
                assertTrue(arch.isSimpleDescriptorCreatingSyscall(arch.creat.toLong()))
            }
            if (arch.openat >= 0) {
                assertTrue(arch.isSimpleDescriptorCreatingSyscall(arch.openat.toLong()))
            }
            if (arch.getpid >= 0) {
                assertFalse(arch.isSimpleDescriptorCreatingSyscall(arch.getpid.toLong()))
            }
        }
    }
}
